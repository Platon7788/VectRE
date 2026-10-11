//! Отрисовка кадра egui в текстуру wgpu без окна и чтение её в RGBA.
//!
//! Путь рисования — тот же, что у окна (`event_loop/host.rs::paint`):
//! `egui_wgpu::Renderer` с умолчаниями, очистка цветом подложки
//! (`ground_clear_color`), линейный (не sRGB) формат цели — окно тоже
//! снимает sRGB-суффикс с формата поверхности. Разница с окном одна: цель —
//! текстура, а не кадр поверхности, поэтому окна ОС нет вовсе.

use anyhow::{Context, Result, anyhow, bail};
use egui_wgpu::{Renderer, RendererOptions, ScreenDescriptor};

use crate::event_loop::util::ground_clear_color;

/// Формат цели: линейный RGBA8, байты читаются как есть в PNG.
const FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Rgba8Unorm;

/// Переменная окружения: `1` — сразу программный адаптер (WARP на
/// Windows), не пробуя видеокарту.
pub(crate) const FORCE_SOFTWARE_ENV: &str = "VECTRE_SHOTS_SOFTWARE";

/// Устройство, рендерер egui и цель отрисовки одного размера.
pub(crate) struct Offscreen {
    device: wgpu::Device,
    queue: wgpu::Queue,
    renderer: Renderer,
    target: wgpu::Texture,
    size: [u32; 2],
    /// Чем рисовали: «имя адаптера (бэкенд)» — пишется в отчёт.
    pub(crate) adapter: String,
}

impl Offscreen {
    /// Видеокарта (DX12, низкое энергопотребление), иначе — программный
    /// адаптер; [`FORCE_SOFTWARE_ENV`] — сразу программный.
    pub(crate) fn new(size: [u32; 2]) -> Result<Self> {
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
            // Как у окна (`gpu.rs`): DX12; программный адаптер DX12 — WARP.
            backends: wgpu::Backends::DX12,
            ..wgpu::InstanceDescriptor::new_without_display_handle()
        });
        let software_only = std::env::var(FORCE_SOFTWARE_ENV).is_ok_and(|v| v == "1");
        let adapter = if software_only {
            request_adapter(&instance, true)
        } else {
            request_adapter(&instance, false).or_else(|hw| {
                request_adapter(&instance, true)
                    .map_err(|sw| anyhow!("no GPU adapter ({hw}) and no software one ({sw})"))
            })
        }?;
        let info = adapter.get_info();
        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("vect-ui shots device"),
            required_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::default(),
            memory_hints: wgpu::MemoryHints::Performance,
            trace: wgpu::Trace::Off,
            experimental_features: wgpu::ExperimentalFeatures::default(),
        }))
        .context("wgpu request_device")?;
        let target = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("vect-ui shot"),
            size: wgpu::Extent3d { width: size[0], height: size[1], depth_or_array_layers: 1 },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: FORMAT,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let renderer = Renderer::new(&device, FORMAT, RendererOptions::default());
        Ok(Self {
            device,
            queue,
            renderer,
            target,
            size,
            adapter: format!("{} ({:?})", info.name, info.backend),
        })
    }

    /// Наибольшая сторона текстуры — в `RawInput` кадра, как у окна.
    pub(crate) fn max_texture_side(&self) -> usize {
        self.device.limits().max_texture_dimension_2d as usize
    }

    /// Изменения одной текстуры кадра (атлас шрифтов, иконки, канвас) —
    /// каждый кадр, не только снимаемый.
    pub(crate) fn update_texture(&mut self, id: egui::TextureId, image: &egui::epaint::ImageDelta) {
        self.renderer.update_texture(&self.device, &self.queue, id, image);
    }

    /// Освободить текстуры, отпущенные кадром (после его отрисовки).
    pub(crate) fn free_textures(&mut self, ids: &[egui::TextureId]) {
        for id in ids {
            self.renderer.free_texture(id);
        }
    }

    /// Нарисовать фигуры кадра и вернуть пиксели RGBA строками сверху вниз.
    pub(crate) fn render(
        &mut self,
        ctx: &egui::Context,
        shapes: Vec<egui::epaint::ClippedShape>,
        pixels_per_point: f32,
    ) -> Result<Vec<u8>> {
        let jobs = ctx.tessellate(shapes, pixels_per_point);
        let view = self.target.create_view(&wgpu::TextureViewDescriptor::default());
        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor { label: Some("shot") });
        let screen = ScreenDescriptor { size_in_pixels: self.size, pixels_per_point };
        let user =
            self.renderer.update_buffers(&self.device, &self.queue, &mut encoder, &jobs, &screen);
        {
            let pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("shot pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(ground_clear_color()),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            let mut pass = pass.forget_lifetime();
            self.renderer.render(&mut pass, &jobs, &screen);
        }
        let [w, h] = self.size;
        let row = w * 4;
        let padded =
            row.div_ceil(wgpu::COPY_BYTES_PER_ROW_ALIGNMENT) * wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
        let buffer = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("shot readback"),
            size: u64::from(padded) * u64::from(h),
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        encoder.copy_texture_to_buffer(
            wgpu::TexelCopyTextureInfo {
                texture: &self.target,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            wgpu::TexelCopyBufferInfo {
                buffer: &buffer,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(padded),
                    rows_per_image: Some(h),
                },
            },
            wgpu::Extent3d { width: w, height: h, depth_or_array_layers: 1 },
        );
        self.queue.submit(user.into_iter().chain([encoder.finish()]));
        let (tx, rx) = std::sync::mpsc::channel();
        buffer.map_async(wgpu::MapMode::Read, .., move |r| {
            let _ = tx.send(r);
        });
        self.device
            .poll(wgpu::PollType::Wait { submission_index: None, timeout: None })
            .map_err(|e| anyhow!("wgpu poll: {e}"))?;
        match rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => bail!("map the readback buffer: {e}"),
            Err(_) => bail!("the readback buffer was never mapped"),
        }
        let mapped = buffer.get_mapped_range(..).map_err(|e| anyhow!("mapped range: {e:?}"))?;
        let mut pixels = Vec::with_capacity((row * h) as usize);
        for line in mapped.chunks_exact(padded as usize) {
            pixels.extend_from_slice(&line[..row as usize]);
        }
        drop(mapped);
        buffer.unmap();
        // Окно непрозрачно (`with_transparent(false)`): альфу поверхности
        // композитор не читает — в снимке её тоже нет.
        for px in pixels.as_chunks_mut::<4>().0 {
            px[3] = u8::MAX;
        }
        Ok(pixels)
    }
}

fn request_adapter(instance: &wgpu::Instance, software: bool) -> Result<wgpu::Adapter> {
    pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
        power_preference: wgpu::PowerPreference::LowPower,
        compatible_surface: None,
        force_fallback_adapter: software,
        apply_limit_buckets: false,
    }))
    .map_err(|e| anyhow!("{e}"))
}

/// Записать RGBA `size` в PNG.
pub(crate) fn write_png(path: &std::path::Path, size: [u32; 2], rgba: &[u8]) -> Result<()> {
    let file = std::fs::File::create(path).with_context(|| format!("create {}", path.display()))?;
    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), size[0], size[1]);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut w = enc.write_header().context("png header")?;
    w.write_image_data(rgba).context("png data")?;
    w.finish().context("png finish")?;
    Ok(())
}

/// Вырез `crop` px кадра `size` с левым верхним углом `at`, увеличенный
/// вдвое (каждый пиксель — квадрат 2 × 2, без сглаживания); вырез,
/// выходящий за кадр, обрезается по нему.
pub(crate) fn crop_2x(
    size: [u32; 2],
    rgba: &[u8],
    at: [u32; 2],
    crop: [u32; 2],
) -> ([u32; 2], Vec<u8>) {
    let stride = size[0] as usize;
    let (x0, y0) = (at[0].min(size[0]) as usize, at[1].min(size[1]) as usize);
    let w = (crop[0] as usize).min(size[0] as usize - x0);
    let h = (crop[1] as usize).min(size[1] as usize - y0);
    let mut out = Vec::with_capacity(w * h * 16);
    for y in y0..y0 + h {
        let row = &rgba[(y * stride + x0) * 4..(y * stride + x0 + w) * 4];
        let mut wide = Vec::with_capacity(w * 8);
        for px in row.as_chunks::<4>().0 {
            wide.extend_from_slice(px);
            wide.extend_from_slice(px);
        }
        out.extend_from_slice(&wide);
        out.extend_from_slice(&wide);
    }
    ([w as u32 * 2, h as u32 * 2], out)
}
