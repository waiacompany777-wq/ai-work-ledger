mod offline;
use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::ExitCode;

use awl::receipt;

const HELP: &str = "awl  ·  로컬 연구용 장부
  awl init --chain-id ID [--difficulty N] --output FILE
  --history 명령은 기준값 네 개를 함께 지정할 수 있습니다.
  [--chain-id ID --genesis HASH --height N --tip HASH]
  awl check --history FILE
  awl observe --history FILE --record FILE --chain-id ID --genesis HASH --height N --tip HASH
  observe는 별도로 확보한 기준값 네 개가 필요합니다. 같은 파일에서 베낀 값으로 최신 여부를 확인할 수 없습니다.
  0 서명까지 일치, 3 본문만 일치, 4 장부에 없음, 1 검사 오류, 2 인자 오류
  awl balance ADDRESS --history FILE
  awl reputation ADDRESS --history FILE
  awl mine --history FILE --miner ADDRESS [--pending FILE] --output NEW
  awl receipt export --history FILE (--work-id ID | --commit REF) [--records-only] --output NEW
  awl receipt verify <영수증> [--file <결과물> --salt-file <소금> | --commit <커밋|저장소@커밋>] [--genesis <첫 블록 해시>]";
const USAGE_ERROR: &str = "명령 사용법이 잘못됐습니다. --help 로 확인하세요.";
const UNAVAILABLE: &str = "현재 사용할 수 없는 명령입니다. --help 로 확인하세요.";

enum Command<'a> {
    Help,
    Version,
    UsageError,
    Unavailable,
    ReceiptVerify {
        path: &'a Path,
        file: Option<&'a Path>,
        salt_file: Option<&'a Path>,
        commit: Option<&'a str>,
        genesis: Option<&'a str>,
    },
}

fn split_option(arg: &OsStr) -> (&[u8], Option<&OsStr>) {
    let bytes = arg.as_bytes();
    match bytes.iter().position(|&byte| byte == b'=') {
        Some(index) => (
            &bytes[..index],
            Some(OsStr::from_bytes(&bytes[index + 1..])),
        ),
        None => (bytes, None),
    }
}

fn next_command<'a>(
    args: &mut impl Iterator<Item = &'a OsStr>,
    online: &mut bool,
) -> Option<&'a [u8]> {
    loop {
        let arg = args.next()?;
        let (name, value) = split_option(arg);
        match name {
            b"--home" | b"--chain-id" | b"--passphrase-file" | b"--passphrase-fd" => {
                *online = true;
                if value.is_none() {
                    args.next()?;
                }
            }
            _ => return Some(arg.as_bytes()),
        }
    }
}

fn parse_verify<'a>(mut args: impl Iterator<Item = &'a OsStr>) -> Command<'a> {
    let mut path = None;
    let mut file = None;
    let mut salt_file = None;
    let mut commit = None;
    let mut genesis = None;
    let mut positional_only = false;

    while let Some(item) = args.next() {
        let bytes = item.as_bytes();
        if !positional_only && bytes == b"--" {
            positional_only = true;
        } else if !positional_only && matches!(bytes, b"-h" | b"--help") {
            return Command::Help;
        } else if !positional_only && bytes.starts_with(b"-") {
            let (option, inline_value) = split_option(item);
            let destination = match option {
                b"--file" => &mut file,
                b"--salt-file" => &mut salt_file,
                b"--commit" => &mut commit,
                b"--genesis" => &mut genesis,
                _ => return Command::UsageError,
            };

            let value = match inline_value {
                Some(value) => value,
                None => match args.next() {
                    Some(value) if !value.as_bytes().starts_with(b"-") => value,
                    _ => return Command::UsageError,
                },
            };
            *destination = Some(value);
        } else if path.is_none() {
            path = Some(Path::new(item));
        } else {
            return Command::UsageError;
        }
    }

    let Some(path) = path else {
        return Command::UsageError;
    };

    if file.is_some() != salt_file.is_some() || (file.is_some() && commit.is_some()) {
        return Command::UsageError;
    }

    let commit = match commit {
        Some(value) => match value.to_str() {
            Some(value) => Some(value),
            None => return Command::UsageError,
        },
        None => None,
    };

    let genesis = match genesis {
        Some(value) => match value.to_str() {
            Some(value)
                if value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) =>
            {
                Some(value)
            }
            _ => return Command::UsageError,
        },
        None => None,
    };

    Command::ReceiptVerify {
        path,
        file: file.map(Path::new),
        salt_file: salt_file.map(Path::new),
        commit,
        genesis,
    }
}

fn parse_command(argv: &[OsString]) -> Command<'_> {
    let mut args = argv.iter().map(OsString::as_os_str);
    let mut online = false;

    match next_command(&mut args, &mut online) {
        Some(b"-h" | b"--help") if !online => Command::Help,
        Some(b"--version") if !online && args.len() == 0 => Command::Version,
        Some(b"receipt") => match next_command(&mut args, &mut online) {
            Some(b"verify") if online => Command::UsageError,
            Some(b"verify") => parse_verify(args),
            Some(b"-h" | b"--help") if !online => Command::Help,
            None => Command::UsageError,
            _ => Command::Unavailable,
        },
        None => Command::UsageError,
        _ => Command::Unavailable,
    }
}

fn emit(out: &mut impl Write, line: &str) -> io::Result<()> {
    writeln!(out, "{line}")?;
    out.flush()
}

fn dispatch(command: Command<'_>, out: &mut impl Write) -> io::Result<i32> {
    match command {
        Command::Help => {
            emit(out, HELP)?;
            Ok(0)
        }
        Command::Version => {
            emit(out, concat!("awl ", env!("CARGO_PKG_VERSION")))?;
            Ok(0)
        }
        Command::UsageError => {
            emit(out, USAGE_ERROR)?;
            Ok(2)
        }
        Command::Unavailable => {
            emit(out, UNAVAILABLE)?;
            Ok(2)
        }
        Command::ReceiptVerify {
            path,
            file,
            salt_file,
            commit,
            genesis,
        } => {
            let (code, lines) = receipt::verify_file(path, commit, genesis, file, salt_file);
            for line in lines {
                emit(out, &line)?;
            }
            let verdict = match code {
                0 => "통과",
                2 => "사용법 오류",
                _ => "실패",
            };
            emit(out, &format!("판정: {verdict} (종료 코드 {code})"))?;
            Ok(code)
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<OsString> = env::args_os().skip(1).collect();
    if let Some(code) = offline::dispatch(&argv) {
        return ExitCode::from(code as u8);
    }
    let command = parse_command(&argv);
    let mut out = io::stdout().lock();

    match dispatch(command, &mut out) {
        Ok(code) => match u8::try_from(code) {
            Ok(code) => ExitCode::from(code),
            Err(_) => ExitCode::FAILURE,
        },
        Err(_) => ExitCode::FAILURE,
    }
}
