//! wgpu: instance, adapter, device, surface. Как в E-NxT `gpu.rs`.

use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use wgpu::{
    Adapter, Device, Instance, InstanceDescriptor, PowerPreference, PresentMode, Queue,
    RequestAdapterOptions, Surface, SurfaceConfiguration, TextureFormat,
};
use winit::window::Window;

pub struct GpuState {
    #[allow(dead_code)]
    pub instance: Instance,
    #[allow(dead_code)]
    pub adapter: Adapter,
    pub device: Device,
    pub queue: Queue,
    pub surface: Surface<'static>,
    pub config: SurfaceConfiguration,
    pub format: TextureFormat,
}

impl GpuState {
    pub fn new(window: Arc<Window>) -> Result<Self> {
        let instance = Instance::new(InstanceDescriptor {
            backends: wgpu::Backends::DX12,
            ..InstanceDescriptor::new_without_display_handle()
        });
        let surface =
            instance.create_surface(Arc::clone(&window)).context("wgpu create_surface")?;

        let adapter = pollster::block_on(instance.request_adapter(&RequestAdapterOptions {
            power_preference: PowerPreference::HighPerformance,
            compatible_surface: Some(&surface),
            force_fallback_adapter: false,
            apply_limit_buckets: false,
        }))
        .map_err(|e| anyhow!("no compatible GPU adapter: {e}"))?;

        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("vect-ui device"),
            required_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::default(),
            memory_hints: wgpu::MemoryHints::Performance,
            trace: wgpu::Trace::Off,
            experimental_features: wgpu::ExperimentalFeatures::default(),
        }))
        .context("wgpu request_device")?;

        let size = window.inner_size();
        let width = size.width.max(1);
        let height = size.height.max(1);
        let mut config = surface
            .get_default_config(&adapter, width, height)
            .ok_or_else(|| anyhow!("surface has no default configuration for this adapter"))?;
        let caps = surface.get_capabilities(&adapter);
        config.present_mode = PresentMode::AutoVsync;
        if config.format.is_srgb() {
            let linear = config.format.remove_srgb_suffix();
            if caps.formats.contains(&linear) {
                config.format = linear;
            } else if let Some(f) = caps.formats.iter().copied().find(|f| !f.is_srgb()) {
                config.format = f;
            }
        }
        surface.configure(&device, &config);
        let format = config.format;
        Ok(Self { instance, adapter, device, queue, surface, config, format })
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        if width == 0 || height == 0 {
            return;
        }
        if width == self.config.width && height == self.config.height {
            return;
        }
        self.config.width = width;
        self.config.height = height;
        self.surface.configure(&self.device, &self.config);
    }

    pub fn reconfigure(&self) {
        self.surface.configure(&self.device, &self.config);
    }
}
