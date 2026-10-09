use super::text::{from_text, strip_parameters};
use super::*;

/// Короткая форма имени; паника — демангер отказал.
fn short(name: &str) -> String {
    name_forms(name).unwrap_or_else(|| panic!("{name}: no forms")).short.clone()
}

/// Имена — из `Engine.dll` дампа владельца (UE2, x86) и его базы IDA 9.2:
/// ожидаемое — то, что IDA показывает в списке функций (short names), байт в
/// байт. Сверка всего дампа (2026-10-03): 21 960 из 21 961 имени с
/// демангдом IDA совпали; расходится одно, `?m_pLastAttrName@FL2XMLNode@@0PB_WB`
/// — у rdex нет `const` самого указателя (запрос R28).
#[test]
fn short_form_matches_ida_on_real_msvc_names() {
    let cases = [
        // Конструкторы, деструктор.
        ("??0FPointRegion@@QAE@PAVAZoneInfo@@@Z", "FPointRegion::FPointRegion(AZoneInfo *)"),
        ("??0ATriggers@@IAE@XZ", "ATriggers::ATriggers(void)"),
        ("??1UPolys@@UAE@XZ", "UPolys::~UPolys(void)"),
        (
            "??0?$TSingleton@VBR_GrpExchanger@@@@QAE@ABV0@@Z",
            "TSingleton<BR_GrpExchanger>::TSingleton<BR_GrpExchanger>(TSingleton<BR_GrpExchanger> const &)",
        ),
        // Операторы: член, свободный, перемещение.
        ("??2APowerups@@SAPAXIPAW4EInternal@@@Z", "APowerups::operator new(uint,EInternal *)"),
        (
            "??4FL2VariationArmorEffectData@@QAEAAU0@$$QAU0@@Z",
            "FL2VariationArmorEffectData::operator=(FL2VariationArmorEffectData &&)",
        ),
        ("??6@YAAAVFArchive@@AAV0@AAUFKeyValuePair@@@Z", "operator<<(FArchive &,FKeyValuePair &)"),
        // Шаблоны и вложенные пространства имён.
        ("?RemoveItem@?$TArray@E@@QAEHABE@Z", "TArray<uchar>::RemoveItem(uchar const &)"),
        (
            "?CalculateOnePercentHighFrameTime@FPerformanceMonitor@@ABEMAAV?$vector@UFFrameTimeData@FPerformanceMonitor@@V?$allocator@UFFrameTimeData@FPerformanceMonitor@@@std@@@std@@@Z",
            "FPerformanceMonitor::CalculateOnePercentHighFrameTime(std::vector<FPerformanceMonitor::FFrameTimeData,std::allocator<FPerformanceMonitor::FFrameTimeData>> &)",
        ),
        (
            "??0FL2XMLNode@@QAE@V?$_com_ptr_t@V?$_com_IIID@UIXMLDOMNode@MSXML2@@$1?_GUID_2933bf80_7b36_11d2_b20e_00c04f983e60@@3U__s_GUID@@B@@@@@Z",
            "FL2XMLNode::FL2XMLNode(_com_ptr_t<_com_IIID<MSXML2::IXMLDOMNode,&__s_GUID const _GUID_2933bf80_7b36_11d2_b20e_00c04f983e60>>)",
        ),
        // Статический член, `const`-метод (IDA его `const` не пишет), vararg,
        // свободная `__cdecl`, 64-битные типы.
        (
            "?StaticClass@AServerBlockingVolume@@SAPAVUClass@@XZ",
            "AServerBlockingVolume::StaticClass(void)",
        ),
        ("?IsUnicode@FL2TextInfomation@@QBEHXZ", "FL2TextInfomation::IsUnicode(void)"),
        (
            "?WrappedPrintf@UCanvas@@QAAXPAVUFont@@HPB_WZZ",
            "UCanvas::WrappedPrintf(UFont *,int,wchar_t const *,...)",
        ),
        ("?GetBytesPerPixel@@YAHW4ETextureFormat@@H@Z", "GetBytesPerPixel(ETextureFormat,int)"),
        (
            "?ResourceCached@URenderDevice@@UAEH_K@Z",
            "URenderDevice::ResourceCached(unsigned __int64)",
        ),
        (
            "?MakeKey@FL2ArmorResourceData@@SAKGW4EMeshType@@@Z",
            "FL2ArmorResourceData::MakeKey(ushort,EMeshType)",
        ),
        // Указатели на функцию и на член: без соглашения, как у IDA.
        (
            "?breadthPathTo@APawn@@QAEPAVANavigationPoint@@P6AMPAV2@PAV1@M@Z0HPAMH@Z",
            "APawn::breadthPathTo(float (*)(ANavigationPoint *,APawn *,float),ANavigationPoint *,int,float *,int)",
        ),
        (
            "?Iterate@UMasterLevel@@QAEXP8ULevel@@AEXXZ@Z",
            "UMasterLevel::Iterate(void (ULevel::*)(void))",
        ),
        // Данные: тип и имя.
        ("?PrivateStaticClass@UFont@@0VUClass@@A", "UClass UFont::PrivateStaticClass"),
        ("?GStats@@3VFStats@@A", "FStats GStats"),
        (
            "?__FUNC_NAME__@?2??Serialize@FL2HomunSlotData@@QAEXAAVFArchive@@@Z@4QB_WB",
            "wchar_t const * const `FL2HomunSlotData::Serialize(FArchive &)'::`3'::__FUNC_NAME__",
        ),
        // vftable, RTTI — без структуры у rdex, по тексту.
        ("??_7exception@std@@6B@", "const std::exception::`vftable'"),
        (
            "??_7ActorFuncD@?O@??AddAgitInfo@FL2GameData@@QAEXHPAE@Z@6B@",
            "const `FL2GameData::AddAgitInfo(int,uchar *)'::`14'::ActorFuncD::`vftable'",
        ),
        ("??_R0?AVUL2Font@@@8", "UL2Font `RTTI Type Descriptor'"),
        ("??_R4ASkyRenderInfo@@6B@", "const ASkyRenderInfo::`RTTI Complete Object Locator'"),
        (
            "??_R1A@?0A@EA@FL2CostumeManager@@8",
            "FL2CostumeManager::`RTTI Base Class Descriptor at (0,-1,0,64)'",
        ),
        ("??_R3AParticleProjector@@8", "AParticleProjector::`RTTI Class Hierarchy Descriptor'"),
    ];
    for (mangled, ida) in cases {
        assert_eq!(short(mangled), ida, "{mangled}");
    }
}

/// Формы, которых в дампе нет: thunk со сдвигом `this`, удаляющий
/// деструктор, оператор приведения, имя типа RTTI, Itanium.
#[test]
fn short_form_of_thunks_specials_and_other_flavours() {
    assert_eq!(short("?f@B@@W7EAAXXZ"), "[thunk]:B::f`adjustor{8}'(void)");
    assert_eq!(short("?f@B@@WBA@EAAXXZ"), "[thunk]:B::f`adjustor{16}'(void)");
    assert_eq!(short("??_GFoo@@UEAAPEAXI@Z"), "Foo::`scalar deleting destructor'(uint)");
    assert_eq!(short("??BFoo@@QBEHXZ"), "Foo::operator int(void)");
    assert_eq!(short(".?AVCClientSocket@@"), "CClientSocket");
    assert_eq!(
        short(".?AV?$vector@HV?$allocator@H@std@@@std@@"),
        "std::vector<int,std::allocator<int>>"
    );
    let it = name_forms("_ZN3foo3barEi").expect("itanium");
    assert_eq!((it.short.as_str(), it.bare.as_str()), ("foo::bar(int)", "foo::bar"));
}

#[test]
fn full_and_bare_forms() {
    let f = name_forms("?IsUnicode@FL2TextInfomation@@QBEHXZ").unwrap();
    assert_eq!(f.full, "public: int __thiscall FL2TextInfomation::IsUnicode(void)const ");
    assert_eq!(f.bare, "FL2TextInfomation::IsUnicode");
    let op = name_forms("??6@YAAAVFArchive@@AAV0@AAUFKeyValuePair@@@Z").unwrap();
    assert_eq!(op.bare, "operator<<");
    let data = name_forms("?GStats@@3VFStats@@A").unwrap();
    assert_eq!(data.bare, "GStats");
}

/// Не искажённые имена — ни форм, ни перемен в каком-либо режиме.
#[test]
fn plain_names_are_shown_as_they_are_in_every_mode() {
    for plain in ["sub_63221000", "GetProcAddress", "CClientSocket::OnRecv", "?", "", "_Z", "Zoo"] {
        assert!(name_forms(plain).is_none(), "{plain}");
        for mode in NameDisplay::ALL {
            assert_eq!(shown_name(plain, mode), plain);
            assert_eq!(c_name(plain, mode), plain);
        }
    }
    let long = format!("?{}@@YAXXZ", "a".repeat(2000));
    assert!(name_forms(&long).is_none(), "longer than the demangler is given");
}

#[test]
fn modes_pick_the_form_and_c_drops_parameters() {
    let raw = "??0ATriggers@@IAE@XZ";
    assert_eq!(shown_name(raw, NameDisplay::Short), "ATriggers::ATriggers(void)");
    assert_eq!(
        shown_name(raw, NameDisplay::Full),
        "protected: __thiscall ATriggers::ATriggers(void)"
    );
    assert_eq!(shown_name(raw, NameDisplay::Mangled), raw);
    assert_eq!(c_name(raw, NameDisplay::Short), "ATriggers::ATriggers");
    assert_eq!(c_name(raw, NameDisplay::Full), "ATriggers::ATriggers");
    assert_eq!(c_name(raw, NameDisplay::Mangled), raw);
    assert!(Arc::ptr_eq(&name_forms(raw).unwrap(), &name_forms(raw).unwrap()), "cached once");
}

#[test]
fn any_form_matches_mangled_short_and_full() {
    let raw = "?GetBytesPerPixel@@YAHW4ETextureFormat@@H@Z";
    let has = |needle: &str| any_form(raw, |n| n.contains(needle));
    assert!(has("YAHW4"), "mangled");
    assert!(has("GetBytesPerPixel(ETextureFormat,int)"), "short");
    assert!(has("int __cdecl GetBytesPerPixel(enum ETextureFormat"), "full");
    assert!(!has("UFont"));
    assert!(any_form("sub_401000", |n| n == "sub_401000"));
}

#[test]
fn display_keys_round_trip() {
    for mode in NameDisplay::ALL {
        assert_eq!(NameDisplay::from_key(mode.key()), Some(mode));
    }
    assert_eq!(NameDisplay::from_key("demangled"), None);
    assert_eq!(NameDisplay::default(), NameDisplay::Short);
}

#[test]
fn text_rules() {
    assert_eq!(
        from_text("public: static class UClass * __cdecl F(unsigned int, enum E)"),
        "UClass * __cdecl F(uint,E)"
    );
    assert_eq!(from_text("struct Foo<class Bar<int> >"), "Foo<Bar<int>>");
    assert_eq!(from_text("unsigned __int64"), "unsigned __int64", "no `u` word for __int64");
    assert_eq!(from_text("myclass x"), "myclass x", "a word inside an identifier stays");
    assert_eq!(strip_parameters("ns::f(int, g(char))"), "ns::f");
    assert_eq!(strip_parameters("Foo::operator()(int)"), "Foo::operator()");
    assert_eq!(strip_parameters("plain"), "plain");
    assert_eq!(strip_parameters("(void)"), "(void)");
}

/// LST-4: класс символа по имени — vftable, RTTI, переменная, строковый
/// литерал — данные; функция, динамический инициализатор — код; имя без
/// искажения не решает ничего.
#[test]
fn symbol_class_tells_data_from_code() {
    let data = [
        "??_7UBTQuery@@6B@",
        "??_R4UBTQuery@@6B@",
        "??_R0?AVUBTQuery@@@8",
        "?GPropObject@@3PAVUObject@@A",
        "?m_pLastAttrName@FL2XMLNode@@0PB_WB",
        "??_C@_05ABCDEFGH@point?$AA@",
        ".?AVUBTQuery@@",
        "_ZTV3Foo",
        "_ZTI3Foo",
    ];
    for name in data {
        assert_eq!(symbol_class(name), SymbolClass::Data, "{name}");
    }
    let code = [
        "??0FPointRegion@@QAE@PAVAZoneInfo@@@Z",
        "??1UPolys@@UAE@XZ",
        "?execDrawText@UCanvas@@QAEXAAUFFrame@@QAX@Z",
    ];
    for name in code {
        assert_eq!(symbol_class(name), SymbolClass::Code, "{name}");
    }
    for name in ["intUCanvasexecDrawText", "DllMain", "ord_12", "_ZN3Foo3barEv"] {
        assert_eq!(symbol_class(name), SymbolClass::Unknown, "{name}");
    }
    // Слот: данные, только если ни одно имя не код.
    assert!(export_names_data(["??_7UBTQuery@@6B@", "alias"]));
    assert!(!export_names_data(["??_7UBTQuery@@6B@", "??1UPolys@@UAE@XZ"]));
    assert!(!export_names_data(["intUCanvasexecDrawText"]));
}

/// LST-4: имена `std::` в короткой форме — как у IDA 9.2 на `Engine.dll`
/// (ожидаемое — её `short`, байт в байт); полная форма — точная, как была.
#[test]
fn std_typedefs_in_the_short_form_match_ida() {
    let cases = [
        ("??_7?$basic_ios@_WU?$char_traits@_W@std@@@std@@6B@", "const std::wios::`vftable'"),
        ("??_7?$basic_ios@DU?$char_traits@D@std@@@std@@6B@", "const std::ios::`vftable'"),
        ("??_7?$basic_ostream@DU?$char_traits@D@std@@@std@@6B@", "const std::ostream::`vftable'"),
        (
            "??_7?$basic_istream@_WU?$char_traits@_W@std@@@std@@6B@",
            "const std::wistream::`vftable'",
        ),
        ("??_7?$basic_ofstream@DU?$char_traits@D@std@@@std@@6B@", "const std::ofstream::`vftable'"),
        (
            "??_7?$basic_filebuf@_WU?$char_traits@_W@std@@@std@@6B@",
            "const std::wfilebuf::`vftable'",
        ),
        (
            "??_7?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@6B@",
            "const std::wstreambuf::`vftable'",
        ),
        (
            "??_7?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@6B@",
            "const std::num_put<char,std::ostreambuf_iterator<char>>::`vftable'",
        ),
        (
            "??_7?$money_get@GV?$istreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@6B@",
            "const std::money_get<ushort,std::istreambuf_iterator<ushort>>::`vftable'",
        ),
        (
            "??_R0?AV?$num_put@GV?$ostreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@@8",
            "std::num_put<ushort,std::ostreambuf_iterator<ushort>> `RTTI Type Descriptor'",
        ),
        // Без правила — как было.
        ("??_7?$_Mpunct@G@std@@6B@", "const std::_Mpunct<ushort>::`vftable'"),
        (
            "??_7?$codecvt@GDU_Mbstatet@@@std@@6B@",
            "const std::codecvt<ushort,char,_Mbstatet>::`vftable'",
        ),
    ];
    for (raw, ida) in cases {
        assert_eq!(short(raw), ida, "{raw}");
        let full = &name_forms(raw).unwrap().full;
        assert_eq!(Some(full), crate::demangle(raw).as_ref(), "full stays exact");
    }
    // Строка: typedef только с `allocator` того же типа.
    let f = "?f@@YAXABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z";
    assert_eq!(short(f), "f(std::string const &)");
    let w = "?f@@YAXABV?$basic_string@_WU?$char_traits@_W@std@@V?$allocator@_W@2@@std@@@Z";
    assert_eq!(short(w), "f(std::wstring const &)");
    // `operator<<` и шаблон внутри не ломаются.
    let op = "??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QAEAAV01@H@Z";
    assert_eq!(short(op), "std::ostream::operator<<(int)");
}

/// R28 (rdex eb905e80, `MsvcStructured::unconsumed`): метки IDA с хвостом
/// после конца искажённого имени (`_SEH`, `_1` — из `Engine.dll` дампа
/// владельца) показываются демангдом с хвостом во всех формах: `…@Z`,
/// `…@Z_SEH` и `…@Z_1` — три разных имени; сырое — в режиме `mangled`.
#[test]
fn a_tail_after_the_mangled_name_stays_visible_in_every_form() {
    let plain = "?Tick@AController@@UAEHMW4ELevelTick@@@Z";
    let seh = "?Tick@AController@@UAEHMW4ELevelTick@@@Z_SEH";
    let one = "?Tick@AController@@UAEHMW4ELevelTick@@@Z_1";
    let p = name_forms(plain).unwrap();
    assert_eq!(p.short, "AController::Tick(float,ELevelTick)");
    for (raw, tail) in [(seh, "_SEH"), (one, "_1")] {
        let f = name_forms(raw).unwrap();
        assert_eq!(f.short, format!("{}{tail}", p.short), "{raw}");
        assert_eq!(f.full, format!("{}{tail}", p.full), "{raw}");
        assert_eq!(f.bare, format!("{}{tail}", p.bare), "{raw}");
        for mode in NameDisplay::ALL {
            assert_ne!(shown_name(raw, mode), shown_name(plain, mode), "{raw} {mode:?}");
        }
        assert_eq!(shown_name(raw, NameDisplay::Mangled), raw);
    }
    assert_ne!(name_forms(seh).unwrap().short, name_forms(one).unwrap().short);
}
