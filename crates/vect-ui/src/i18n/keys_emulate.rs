//! The bounded PE function invocation dialog.

macro_rules! emulate_keys {
    ($then:ident $(, $($more:tt)*)?) => {
        notice_keys! { $then,
            EmulateMenu => ("Выполнить функцию…", "Run function…"),
            EmulateTitle => ("Выполнить функцию", "Run function"),
            EmulateSource => ("Снимок открытого PE · {address}", "Opened PE snapshot · {address}"),
            EmulateHelp => (
                "Запуск в изолированной среде. Файл и проект не изменяются.",
                "Runs in an isolated guest. The file and project are not changed.",
            ),
            EmulateAbi => ("Соглашение о вызове", "Calling convention"),
            EmulateSteps => ("Лимит инструкций", "Instruction limit"),
            EmulateArgs => ("Аргументы по одному на строку", "One argument per line"),
            EmulateArgsHelp => (
                "Число, 0xHEX, hex:…, text:…, utf16:… или out:размер",
                "Number, 0xHEX, hex:…, text:…, utf16:… or out:size",
            ),
            EmulateBadArgument => ("Неверный аргумент №{n}", "Invalid argument {n}"),
            EmulateArgCount => ("Слишком много аргументов", "Too many arguments"),
            EmulateInputSize => ("Слишком большой ввод аргументов", "Argument input is too large"),
            EmulateRun => ("Запустить", "Run"),
            EmulateClose => ("Закрыть", "Close"),
            EmulateCancel => ("Остановить", "Stop"),
            EmulateRunning => ("Выполняется…", "Running…"),
            EmulateCancelling => ("Остановка запрошена…", "Stop requested…"),
            EmulateCancelled => ("Выполнение отменено", "Execution cancelled"),
            EmulateReturned => ("Функция вернулась", "Function returned"),
            EmulateStopped => ("Остановлено без возврата", "Stopped without returning"),
            EmulateRefused => ("Запуск отклонён", "Run refused"),
            EmulateWorkerFailed => ("Фоновый запуск завершился ошибкой", "Background execution failed"),
            EmulateStepLimit => ("лимит инструкций", "instruction limit"),
            EmulateWallLimit => ("лимит времени", "time limit"),
            EmulateCallLimit => ("лимит вызовов API", "API call limit"),
            EmulateMemoryLimit => ("лимит памяти хоста для гостя", "guest backing memory limit"),
            EmulateGuestException => ("исключение гостя", "guest exception"),
            EmulateUnsupported => ("неподдерживаемая инструкция", "unsupported instruction"),
            EmulateUnmapped => ("обращение к неотображённой памяти", "unmapped memory access"),
            EmulateImport => ("неподдерживаемый импорт", "unsupported import"),
            EmulateOtherStop => ("эмулятор не подтвердил возврат", "emulator did not confirm a return"),
            EmulateExecuted => ("Инструкций: {n}", "Instructions: {n}"),
            EmulateBuffer => ("Аргумент {n} · {shown}/{len} байт", "Argument {n} · {shown}/{len} bytes"),
            $($($more)*)?
        }
    };
}
