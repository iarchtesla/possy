// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use crate::clipboard::copy_to_clipboard;
use crate::interactive::{generate_secure_password, prompt_master_password};
use crate::totp::{self, TotpEntry};
use crate::vault::{Credential, RefreshOutcome, VaultGuard};
use anyhow::{anyhow, Result};
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::Once;
use std::time::{Duration, Instant};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use zeroize::Zeroizing;

const ENTER_SCREEN: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H";
const LEAVE_SCREEN: &[u8] = b"\x1b[0m\x1b[?25h\x1b[?1049l";
const MIN_WIDTH: usize = 40;
const MIN_HEIGHT: usize = 10;
const MAX_TERMINAL_COLS: usize = 512;
const MAX_TERMINAL_ROWS: usize = 256;
const STATUS_TTL: Duration = Duration::from_secs(4);
const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const ESCAPE_TIMEOUT: Duration = Duration::from_millis(30);
const MAX_PENDING_INPUT: usize = 4096;
const INPUT_LIMIT: usize = 4096;
const FILTER_LIMIT: usize = 128;
const FIELD_LABEL_WIDTH: usize = 10;
const HUB_HORIZONTAL_MARGIN: usize = 2;
const HUB_CARD_GAP: usize = 2;
const HUB_SIDE_BY_SIDE_MIN_WIDTH: usize = 56;
const HUB_CARD_MAX_WIDTH: usize = 34;
const HUB_STACKED_CARD_MAX_WIDTH: usize = 46;
const HUB_CARD_HEIGHT: usize = 3;
const HUB_LOGO_CARD_GAP: usize = 2;
const HUB_LOGO_MIN_PADDING: usize = 2;
const HUB_LOGO_WIDTH: usize = 34;
const HUB_LOGO_MIN_WIDTH: usize = HUB_LOGO_WIDTH + HUB_HORIZONTAL_MARGIN * 2;
const HUB_LOGO_ROWS: [&str; 5] = [
    "█▀▀▀▀▄ ▄▀▀▀▀▄ ▄▀▀▀▀▀ ▄▀▀▀▀▀ █    █",
    "█    █ █    █ ▀▄▄▄▄  ▀▄▄▄▄  █    █",
    "█    █ █    █      █      █ █    █",
    "█▀▀▀▀   ▀▀▀▀  ▀▀▀▀▀  ▀▀▀▀▀   ▀▀▀▀█",
    "▀                            ▀▀▀▀ ",
];
const TERMINAL_SIGNALS: [libc::c_int; 7] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGTSTP,
    libc::SIGCONT,
    libc::SIGWINCH,
];

static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);
static SUSPENDED: AtomicBool = AtomicBool::new(false);
static RESIZE_PENDING: AtomicBool = AtomicBool::new(false);
static SAVED_TERMIOS: AtomicPtr<libc::termios> = AtomicPtr::new(std::ptr::null_mut());
static PANIC_HOOK: Once = Once::new();

extern "C" fn terminate_signal(signal: libc::c_int) {
    emergency_restore();
    unsafe {
        // SAFETY: `_exit` is async-signal-safe and terminates without running destructors.
        libc::_exit(128 + signal);
    }
}

extern "C" fn resize_signal(_: libc::c_int) {
    RESIZE_PENDING.store(true, Ordering::Release);
}

extern "C" fn suspend_signal(_: libc::c_int) {
    if TERMINAL_ACTIVE.load(Ordering::Acquire) {
        emergency_restore();
        SUSPENDED.store(true, Ordering::Release);
    }
    reset_suspend_handler();
    unsafe {
        // SAFETY: `raise` sends SIGTSTP to the current thread; the handler returns and the unblocked default action stops the process.
        libc::raise(libc::SIGTSTP);
    }
}

extern "C" fn continue_signal(_: libc::c_int) {
    if !SUSPENDED.swap(false, Ordering::AcqRel) {
        return;
    }
    if !install_suspend_handler_raw() {
        return;
    }
    let pointer = SAVED_TERMIOS.load(Ordering::Acquire);
    if pointer.is_null() {
        return;
    }
    let original = unsafe {
        // SAFETY: `pointer` refers to the saved original termios owned by TerminalGuard.
        *pointer
    };
    let raw = build_raw_mode(&original);
    let mut set: libc::sigset_t = unsafe {
        // SAFETY: zero-initialized sigset is valid for sigemptyset.
        std::mem::zeroed()
    };
    let mut previous: libc::sigset_t = unsafe {
        // SAFETY: zero-initialized sigset is valid output storage for sigprocmask.
        std::mem::zeroed()
    };
    unsafe {
        // SAFETY: `set` and `previous` are valid stack storage.
        libc::sigemptyset(&mut set);
        for signal in TERMINAL_SIGNALS {
            libc::sigaddset(&mut set, signal);
        }
    }
    let blocked = unsafe {
        // SAFETY: `set` and `previous` are valid sigset storage.
        libc::sigprocmask(libc::SIG_BLOCK, &set, &mut previous) == 0
    };
    let result = unsafe {
        // SAFETY: `raw` is a valid initialized termios structure for fd 0.
        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &raw)
    };
    if result == 0 {
        raw_write_stderr(ENTER_SCREEN);
        TERMINAL_ACTIVE.store(true, Ordering::Release);
        RESIZE_PENDING.store(true, Ordering::Release);
    }
    if blocked {
        unsafe {
            // SAFETY: `previous` is the signal mask saved by the matching SIG_BLOCK call.
            libc::sigprocmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
        }
    }
}

fn errno_value() -> libc::c_int {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        // SAFETY: `__errno_location` returns a valid pointer to thread-local errno.
        *libc::__errno_location()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    }
}

fn raw_write_stderr(mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let written = unsafe {
            // SAFETY: `bytes` is a valid slice and fd 2 is a valid output descriptor.
            libc::write(libc::STDERR_FILENO, bytes.as_ptr().cast(), bytes.len())
        };
        if written > 0 {
            let count = written as usize;
            if let Some(rest) = bytes.get(count..) {
                bytes = rest;
            } else {
                break;
            }
        } else if written < 0 {
            if errno_value() != libc::EINTR {
                break;
            }
        } else {
            break;
        }
    }
}

fn emergency_restore() {
    if !TERMINAL_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let pointer = SAVED_TERMIOS.load(Ordering::Acquire);
    if !pointer.is_null() {
        unsafe {
            // SAFETY: `pointer` refers to the saved original termios owned by TerminalGuard.
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, pointer);
        }
    }
    raw_write_stderr(LEAVE_SCREEN);
    TERMINAL_ACTIVE.store(false, Ordering::Release);
}

struct TerminalGuard {
    handlers: Vec<(libc::c_int, libc::sigaction)>,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        let previous_mask = block_terminal_signals()?;
        let result = (|| -> Result<Self> {
            let original = read_termios()?;
            let raw = build_raw_mode(&original);
            let saved = Box::into_raw(Box::new(original));
            SAVED_TERMIOS.store(saved, Ordering::Release);
            let handlers = match install_signal_handlers() {
                Ok(handlers) => handlers,
                Err(error) => {
                    let pointer = SAVED_TERMIOS.swap(std::ptr::null_mut(), Ordering::AcqRel);
                    if !pointer.is_null() {
                        unsafe {
                            // SAFETY: `pointer` was created by `Box::into_raw` above and is not shared.
                            drop(Box::from_raw(pointer));
                        }
                    }
                    return Err(error);
                }
            };
            let guard = Self { handlers };
            set_termios(&raw)?;
            TERMINAL_ACTIVE.store(true, Ordering::Release);
            PANIC_HOOK.call_once(|| {
                let previous = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |info| {
                    emergency_restore();
                    previous(info);
                }));
            });
            write_stderr(ENTER_SCREEN)?;
            Ok(guard)
        })();
        let restore_result = restore_signal_mask(&previous_mask);
        match (result, restore_result) {
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error.into()),
            (Ok(guard), Ok(())) => Ok(guard),
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let previous_mask = block_terminal_signals().ok();
        emergency_restore();
        SUSPENDED.store(false, Ordering::Release);
        restore_signal_actions(&self.handlers);
        let pointer = SAVED_TERMIOS.swap(std::ptr::null_mut(), Ordering::AcqRel);
        if !pointer.is_null() {
            unsafe {
                // SAFETY: `pointer` was created by `Box::into_raw` on enter and is now unshared.
                drop(Box::from_raw(pointer));
            }
        }
        if let Some(mask) = previous_mask {
            if restore_signal_mask(&mask).is_err() {
                emergency_restore();
            }
        }
    }
}

fn fill_terminal_signal_set(set: &mut libc::sigset_t) {
    unsafe {
        // SAFETY: `set` is valid writable sigset storage.
        libc::sigemptyset(set);
        for signal in TERMINAL_SIGNALS {
            libc::sigaddset(set, signal);
        }
    }
}

fn block_terminal_signals() -> io::Result<libc::sigset_t> {
    let mut set: libc::sigset_t = unsafe {
        // SAFETY: zero-initialized sigset is valid for sigemptyset.
        std::mem::zeroed()
    };
    let mut previous: libc::sigset_t = unsafe {
        // SAFETY: zero-initialized sigset is valid output storage for sigprocmask.
        std::mem::zeroed()
    };
    fill_terminal_signal_set(&mut set);
    let result = unsafe {
        // SAFETY: `set` and `previous` are valid sigset storage.
        libc::sigprocmask(libc::SIG_BLOCK, &set, &mut previous)
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(previous)
}

fn restore_signal_mask(previous: &libc::sigset_t) -> io::Result<()> {
    let result = unsafe {
        // SAFETY: `previous` was saved by a matching sigprocmask call.
        libc::sigprocmask(libc::SIG_SETMASK, previous, std::ptr::null_mut())
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn handler_for(signal: libc::c_int) -> extern "C" fn(libc::c_int) {
    if signal == libc::SIGTSTP {
        suspend_signal
    } else if signal == libc::SIGCONT {
        continue_signal
    } else if signal == libc::SIGWINCH {
        resize_signal
    } else {
        terminate_signal
    }
}

fn set_signal_handler(
    signal: libc::c_int,
    handler: extern "C" fn(libc::c_int),
) -> Result<libc::sigaction> {
    let mut action: libc::sigaction = unsafe {
        // SAFETY: zeroed sigaction is a valid initializer before its fields are set.
        std::mem::zeroed()
    };
    let sa_handler: libc::sighandler_t = handler as *const () as libc::sighandler_t;
    action.sa_sigaction = sa_handler;
    unsafe {
        // SAFETY: `action` is initialized and `previous` receives the old disposition.
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;
        let mut previous: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(signal, &action, &mut previous) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(previous)
    }
}

fn install_suspend_handler_raw() -> bool {
    let mut action: libc::sigaction = unsafe {
        // SAFETY: zeroed sigaction is a valid initializer before its fields are set.
        std::mem::zeroed()
    };
    action.sa_sigaction = suspend_signal as *const () as libc::sighandler_t;
    unsafe {
        // SAFETY: `action` is initialized before installing the handler.
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;
        libc::sigaction(libc::SIGTSTP, &action, std::ptr::null_mut()) == 0
    }
}

fn reset_suspend_handler() {
    let mut action: libc::sigaction = unsafe {
        // SAFETY: zeroed sigaction is a valid initializer before its fields are set.
        std::mem::zeroed()
    };
    action.sa_sigaction = libc::SIG_DFL;
    unsafe {
        // SAFETY: `action` is initialized before installing the default disposition.
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;
        libc::sigaction(libc::SIGTSTP, &action, std::ptr::null_mut());
    }
}

fn restore_signal_actions(previous: &[(libc::c_int, libc::sigaction)]) {
    for (signal, action) in previous.iter().rev() {
        unsafe {
            // SAFETY: `action` is a previously returned disposition for `signal`.
            let _ = libc::sigaction(*signal, action, std::ptr::null_mut());
        }
    }
}

fn install_signal_handlers() -> Result<Vec<(libc::c_int, libc::sigaction)>> {
    let mut previous = Vec::with_capacity(TERMINAL_SIGNALS.len());
    for signal in TERMINAL_SIGNALS {
        match set_signal_handler(signal, handler_for(signal)) {
            Ok(old) => previous.push((signal, old)),
            Err(error) => {
                restore_signal_actions(&previous);
                return Err(error);
            }
        }
    }
    Ok(previous)
}

fn read_termios() -> Result<libc::termios> {
    let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
    let result = unsafe {
        // SAFETY: `termios` points to writable storage for one `termios` value.
        libc::tcgetattr(libc::STDIN_FILENO, termios.as_mut_ptr())
    };
    if result != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe {
        // SAFETY: `tcgetattr` initialized the structure after returning success.
        termios.assume_init()
    })
}

fn build_raw_mode(original: &libc::termios) -> libc::termios {
    let mut raw = *original;
    raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ECHONL | libc::ISIG | libc::IEXTEN);
    raw.c_iflag &= !(libc::IXON | libc::ICRNL | libc::BRKINT | libc::INPCK | libc::ISTRIP);
    raw.c_oflag &= !libc::OPOST;
    raw.c_cflag |= libc::CS8;
    raw.c_cc[libc::VMIN] = 1;
    raw.c_cc[libc::VTIME] = 0;
    raw
}

fn set_termios(termios: &libc::termios) -> Result<()> {
    let result = unsafe {
        // SAFETY: `termios` is a valid initialized termios structure for fd 0.
        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, termios)
    };
    if result != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn write_stderr(bytes: &[u8]) -> Result<()> {
    let mut stderr = io::stderr().lock();
    stderr.write_all(bytes)?;
    stderr.flush()?;
    Ok(())
}

fn clamp_terminal_size(columns: usize, rows: usize) -> (usize, usize) {
    (
        columns.clamp(1, MAX_TERMINAL_COLS),
        rows.clamp(1, MAX_TERMINAL_ROWS),
    )
}

fn terminal_size_from_winsize(size: libc::winsize) -> (usize, usize) {
    if size.ws_col > 0 && size.ws_row > 0 {
        return clamp_terminal_size(usize::from(size.ws_col), usize::from(size.ws_row));
    }
    (80, 24)
}

fn terminal_size() -> (usize, usize) {
    let mut size: libc::winsize = unsafe {
        // SAFETY: zero-initialized `winsize` is valid for `TIOCGWINSZ`.
        std::mem::zeroed()
    };
    let result = unsafe {
        // SAFETY: `size` is writable and fd 2 is an open descriptor.
        libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, &mut size)
    };
    if result == 0 {
        return terminal_size_from_winsize(size);
    }
    (80, 24)
}

fn poll_stdin(timeout_ms: libc::c_int) -> Result<Option<Vec<u8>>> {
    let mut descriptor = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe {
        // SAFETY: one valid `pollfd` entry is supplied.
        libc::poll(&mut descriptor, 1, timeout_ms)
    };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(None);
        }
        return Err(error.into());
    }
    if result == 0 {
        return Ok(None);
    }
    if descriptor.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
        return Err(anyhow!("terminal input error"));
    }
    if descriptor.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
        return Ok(None);
    }
    let mut buffer = [0_u8; 64];
    let read = unsafe {
        // SAFETY: `buffer` is writable and fd 0 is an open descriptor.
        libc::read(libc::STDIN_FILENO, buffer.as_mut_ptr().cast(), buffer.len())
    };
    if read < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(None);
        }
        return Err(error.into());
    }
    if read == 0 {
        return Err(anyhow!("terminal input closed"));
    }
    let count = usize::try_from(read).map_err(|_| anyhow!("invalid input length"))?;
    let bytes = buffer
        .get(..count)
        .ok_or_else(|| anyhow!("invalid input length"))?;
    Ok(Some(bytes.to_vec()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    Char(char),
    Enter,
    Esc,
    Tab,
    BackTab,
    Backspace,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    CtrlC,
    CtrlU,
    Unknown,
}

fn parse_prefix(bytes: &[u8]) -> (Vec<Key>, usize) {
    let mut keys = Vec::new();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            0x1b => {
                let Some(&next) = bytes.get(index + 1) else {
                    return (keys, index);
                };
                if next == b'[' {
                    let start = index + 2;
                    let mut end = start;
                    while let Some(&value) = bytes.get(end) {
                        if (0x40..=0x7e).contains(&value) {
                            break;
                        }
                        end += 1;
                    }
                    let Some(&final_byte) = bytes.get(end) else {
                        return (keys, index);
                    };
                    let params = bytes.get(start..end).unwrap_or(&[]);
                    keys.push(match (final_byte, params) {
                        (b'A', _) => Key::Up,
                        (b'B', _) => Key::Down,
                        (b'C', _) => Key::Right,
                        (b'D', _) => Key::Left,
                        (b'Z', _) => Key::BackTab,
                        (b'H', _) => Key::Home,
                        (b'F', _) => Key::End,
                        (b'~', b"5") => Key::PageUp,
                        (b'~', b"6") => Key::PageDown,
                        (b'~', b"1") | (b'~', b"7") => Key::Home,
                        (b'~', b"4") | (b'~', b"8") => Key::End,
                        _ => Key::Unknown,
                    });
                    index = end + 1;
                    continue;
                }
                if next == b'O' {
                    let Some(&final_byte) = bytes.get(index + 2) else {
                        return (keys, index);
                    };
                    keys.push(match final_byte {
                        b'A' => Key::Up,
                        b'B' => Key::Down,
                        b'C' => Key::Right,
                        b'D' => Key::Left,
                        b'H' => Key::Home,
                        b'F' => Key::End,
                        _ => Key::Unknown,
                    });
                    index += 3;
                    continue;
                }
                keys.push(Key::Esc);
                index += 1;
            }
            0x03 => {
                keys.push(Key::CtrlC);
                index += 1;
            }
            0x15 => {
                keys.push(Key::CtrlU);
                index += 1;
            }
            b'\r' | b'\n' => {
                keys.push(Key::Enter);
                index += 1;
            }
            b'\t' => {
                keys.push(Key::Tab);
                index += 1;
            }
            0x7f | 0x08 => {
                keys.push(Key::Backspace);
                index += 1;
            }
            value if (0x20..0x7f).contains(&value) => {
                keys.push(Key::Char(char::from(value)));
                index += 1;
            }
            value if value >= 0x80 => {
                let rest = bytes.get(index..).unwrap_or(&[]);
                match std::str::from_utf8(rest) {
                    Ok(text) => {
                        for character in text.chars() {
                            keys.push(Key::Char(character));
                        }
                        index = bytes.len();
                    }
                    Err(error) => {
                        let valid = error.valid_up_to();
                        if valid > 0 {
                            if let Some(prefix) = rest.get(..valid) {
                                if let Ok(text) = std::str::from_utf8(prefix) {
                                    for character in text.chars() {
                                        keys.push(Key::Char(character));
                                    }
                                }
                            }
                            index += valid;
                        } else if error.error_len().is_none() {
                            return (keys, index);
                        } else {
                            index += 1;
                        }
                    }
                }
            }
            _ => {
                keys.push(Key::Unknown);
                index += 1;
            }
        }
    }
    (keys, index)
}

#[cfg(test)]
fn parse_keys(bytes: &[u8]) -> Vec<Key> {
    let (mut keys, consumed) = parse_prefix(bytes);
    if bytes.get(consumed..).is_some_and(|rest| rest == [0x1b]) {
        keys.push(Key::Esc);
    }
    keys
}

struct PendingInput {
    bytes: Vec<u8>,
    escape_deadline: Option<Instant>,
}

impl PendingInput {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            escape_deadline: None,
        }
    }

    fn push(&mut self, data: &[u8]) -> Result<()> {
        if self.bytes.len().saturating_add(data.len()) > MAX_PENDING_INPUT {
            return Err(anyhow!("pending terminal input exceeds maximum size"));
        }
        self.bytes.extend_from_slice(data);
        Ok(())
    }

    fn drain_keys(&mut self, now: Instant) -> Vec<Key> {
        let (mut keys, consumed) = parse_prefix(&self.bytes);
        if consumed > 0 {
            self.bytes.drain(..consumed);
        }
        if self.bytes == [0x1b] {
            let deadline = *self
                .escape_deadline
                .get_or_insert_with(|| now + ESCAPE_TIMEOUT);
            if now >= deadline {
                keys.push(Key::Esc);
                self.bytes.clear();
                self.escape_deadline = None;
            }
        } else {
            self.escape_deadline = None;
        }
        keys
    }

    fn poll_timeout_ms(&self, max_ms: libc::c_int) -> libc::c_int {
        if max_ms <= 0 {
            return max_ms;
        }
        let Some(deadline) = self.escape_deadline else {
            return max_ms;
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return 0;
        }
        libc::c_int::try_from(remaining.as_millis().max(1))
            .unwrap_or(max_ms)
            .min(max_ms)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColorMode {
    TrueColor,
    Indexed,
}

impl ColorMode {
    fn detect() -> Self {
        Self::from_colorterm(std::env::var("COLORTERM").ok().as_deref())
    }

    fn from_colorterm(value: Option<&str>) -> Self {
        let value = value.map(str::trim);
        if value.is_some_and(|value| {
            value.eq_ignore_ascii_case("truecolor") || value.eq_ignore_ascii_case("24bit")
        }) {
            Self::TrueColor
        } else {
            Self::Indexed
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Color {
    Rgb(u8, u8, u8),
    Indexed(u8),
}

impl Color {
    fn write_sgr(self, foreground: bool, output: &mut String) {
        output.push_str(if foreground { "38" } else { "48" });
        match self {
            Color::Rgb(red, green, blue) => {
                output.push_str(";2;");
                push_decimal(output, red);
                output.push(';');
                push_decimal(output, green);
                output.push(';');
                push_decimal(output, blue);
            }
            Color::Indexed(index) => {
                output.push_str(";5;");
                push_decimal(output, index);
            }
        }
    }
}

fn push_decimal(output: &mut String, value: u8) {
    let hundreds = value / 100;
    if hundreds > 0 {
        output.push(char::from(b'0' + hundreds));
    }
    let tens = (value / 10) % 10;
    if hundreds > 0 || tens > 0 {
        output.push(char::from(b'0' + tens));
    }
    output.push(char::from(b'0' + value % 10));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ThemeColor {
    rgb: (u8, u8, u8),
    indexed: u8,
}

impl ThemeColor {
    const fn resolve(self, mode: ColorMode) -> Color {
        match mode {
            ColorMode::TrueColor => Color::Rgb(self.rgb.0, self.rgb.1, self.rgb.2),
            ColorMode::Indexed => Color::Indexed(self.indexed),
        }
    }
}

struct Theme {
    background: ThemeColor,
    surface: ThemeColor,
    surface_selected: ThemeColor,
    text: ThemeColor,
    muted: ThemeColor,
    title: ThemeColor,
    accent: ThemeColor,
    accent_strong: ThemeColor,
    border: ThemeColor,
    border_focus: ThemeColor,
    success: ThemeColor,
    danger: ThemeColor,
}

const THEME: Theme = Theme {
    background: ThemeColor {
        rgb: (13, 17, 23),
        indexed: 233,
    },
    surface: ThemeColor {
        rgb: (22, 27, 34),
        indexed: 234,
    },
    surface_selected: ThemeColor {
        rgb: (45, 50, 57),
        indexed: 236,
    },
    text: ThemeColor {
        rgb: (201, 209, 217),
        indexed: 252,
    },
    muted: ThemeColor {
        rgb: (139, 148, 158),
        indexed: 246,
    },
    title: ThemeColor {
        rgb: (240, 246, 252),
        indexed: 255,
    },
    accent: ThemeColor {
        rgb: (230, 237, 243),
        indexed: 254,
    },
    accent_strong: ThemeColor {
        rgb: (240, 246, 252),
        indexed: 255,
    },
    border: ThemeColor {
        rgb: (110, 118, 129),
        indexed: 243,
    },
    border_focus: ThemeColor {
        rgb: (201, 209, 217),
        indexed: 252,
    },
    success: ThemeColor {
        rgb: (158, 169, 178),
        indexed: 248,
    },
    danger: ThemeColor {
        rgb: (240, 246, 252),
        indexed: 255,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    Base,
    Muted,
    Strong,
    Accent,
    Logo,
    Danger,
    Success,
    Header,
    HeaderRule,
    Footer,
    Panel,
    PanelMuted,
    PanelStrong,
    PanelAccent,
    PanelBorder,
    PanelQuietBorder,
    PanelSelected,
    PanelSelectedStrong,
    PanelSelectedAccent,
    PanelSelectedBorder,
}

impl Style {
    const fn colors(self) -> (ThemeColor, ThemeColor) {
        match self {
            Style::Base => (THEME.text, THEME.background),
            Style::Muted => (THEME.muted, THEME.background),
            Style::Strong => (THEME.title, THEME.background),
            Style::Accent => (THEME.accent, THEME.background),
            Style::Logo => (THEME.text, THEME.background),
            Style::Danger => (THEME.danger, THEME.background),
            Style::Success => (THEME.success, THEME.background),
            Style::Header => (THEME.title, THEME.surface),
            Style::HeaderRule => (THEME.border, THEME.background),
            Style::Footer => (THEME.muted, THEME.surface),
            Style::Panel => (THEME.text, THEME.surface),
            Style::PanelMuted => (THEME.muted, THEME.surface),
            Style::PanelStrong => (THEME.title, THEME.surface),
            Style::PanelAccent => (THEME.accent_strong, THEME.surface),
            Style::PanelBorder => (THEME.border_focus, THEME.surface),
            Style::PanelQuietBorder => (THEME.border, THEME.surface),
            Style::PanelSelected => (THEME.text, THEME.surface_selected),
            Style::PanelSelectedStrong => (THEME.title, THEME.surface_selected),
            Style::PanelSelectedAccent => (THEME.accent, THEME.surface_selected),
            Style::PanelSelectedBorder => (THEME.border, THEME.surface_selected),
        }
    }

    const fn bold(self) -> bool {
        matches!(
            self,
            Style::Strong
                | Style::Logo
                | Style::Header
                | Style::PanelStrong
                | Style::PanelAccent
                | Style::PanelSelectedStrong
                | Style::PanelSelectedAccent
        )
    }

    fn write_sgr(self, mode: ColorMode, output: &mut String) {
        let (foreground, background) = self.colors();
        output.push_str("\x1b[0");
        if self.bold() {
            output.push_str(";1");
        }
        output.push(';');
        foreground.resolve(mode).write_sgr(true, output);
        output.push(';');
        background.resolve(mode).write_sgr(false, output);
        output.push('m');
    }
}

#[derive(Clone, Copy)]
struct Cell {
    ch: char,
    style: Style,
    width: u8,
}

impl Cell {
    const fn blank(style: Style) -> Self {
        Self {
            ch: ' ',
            style,
            width: 1,
        }
    }
}

struct Canvas {
    width: usize,
    height: usize,
    cells: Vec<Cell>,
    color_mode: ColorMode,
}

impl Canvas {
    fn new(width: usize, height: usize, color_mode: ColorMode) -> Self {
        let width = width.clamp(1, MAX_TERMINAL_COLS);
        let height = height.clamp(1, MAX_TERMINAL_ROWS);
        Self {
            width,
            height,
            cells: vec![Cell::blank(Style::Base); width * height],
            color_mode,
        }
    }

    fn clear_overlap(&mut self, x: usize, y: usize, style: Style) {
        if x >= self.width || y >= self.height {
            return;
        }
        let index = y * self.width + x;
        let width = self.cells[index].width;
        if width == 2 {
            self.cells[index] = Cell::blank(style);
            if x + 1 < self.width {
                self.cells[index + 1] = Cell::blank(style);
            }
        } else if width == 0 {
            if x > 0 {
                let previous = index.saturating_sub(1);
                if self.cells[previous].width == 2 {
                    self.cells[previous] = Cell::blank(style);
                }
            }
            self.cells[index] = Cell::blank(style);
        }
    }

    fn blank_cell(&mut self, x: usize, y: usize, style: Style) {
        if x >= self.width || y >= self.height {
            return;
        }
        self.clear_overlap(x, y, style);
        let index = y * self.width + x;
        self.cells[index] = Cell::blank(style);
    }

    fn fill_rect(&mut self, x: usize, y: usize, width: usize, height: usize, style: Style) {
        let end_x = x.saturating_add(width).min(self.width);
        let end_y = y.saturating_add(height).min(self.height);
        for row in y..end_y {
            for column in x..end_x {
                self.blank_cell(column, row, style);
            }
        }
    }

    fn put(&mut self, x: usize, y: usize, text: &str, style: Style, max_width: usize) -> usize {
        if y >= self.height || x >= self.width {
            return 0;
        }
        let end = x.saturating_add(max_width).min(self.width);
        let mut column = x;
        for raw_character in text.chars() {
            if column >= end {
                break;
            }
            let character = if raw_character.is_control() {
                ' '
            } else {
                raw_character
            };
            let width = UnicodeWidthChar::width(character).unwrap_or(0);
            if width == 0 {
                continue;
            }
            if column.saturating_add(width) > end {
                break;
            }
            self.clear_overlap(column, y, style);
            if width == 2 {
                self.clear_overlap(column + 1, y, style);
                let index = y * self.width + column;
                self.cells[index] = Cell {
                    ch: character,
                    style,
                    width: 2,
                };
                if let Some(next) = self.cells.get_mut(index + 1) {
                    *next = Cell {
                        ch: ' ',
                        style,
                        width: 0,
                    };
                }
                column += 2;
            } else {
                let index = y * self.width + column;
                self.cells[index] = Cell {
                    ch: character,
                    style,
                    width: 1,
                };
                column += 1;
            }
        }
        column.saturating_sub(x)
    }

    fn render(&self) -> String {
        let mut output = String::with_capacity(self.width.saturating_mul(self.height));
        output.push_str("\x1b[H");
        for row in 0..self.height {
            let mut current = Style::Base;
            current.write_sgr(self.color_mode, &mut output);
            output.push_str("\x1b[2K");
            let mut column = 0;
            while column < self.width {
                let cell = self.cells[row * self.width + column];
                if cell.width == 0 {
                    column += 1;
                    continue;
                }
                if cell.style != current {
                    current = cell.style;
                    current.write_sgr(self.color_mode, &mut output);
                }
                output.push(cell.ch);
                let step = if cell.width == 2 { 2 } else { 1 };
                column += step;
            }
            output.push_str("\x1b[0m");
            if row + 1 < self.height {
                output.push_str("\r\n");
            }
        }
        output
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        self.cells.fill(Cell::blank(Style::Base));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Passwords,
    Authenticator,
}

impl Section {
    fn label(self) -> &'static str {
        match self {
            Section::Passwords => "Password Manager",
            Section::Authenticator => "Authenticator",
        }
    }

    fn other(self) -> Self {
        match self {
            Section::Passwords => Section::Authenticator,
            Section::Authenticator => Section::Passwords,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
    Hub,
    List,
    Detail,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusKind {
    Info,
    Success,
    Error,
}

impl StatusKind {
    fn style(self) -> Style {
        match self {
            StatusKind::Info => Style::Accent,
            StatusKind::Success => Style::Success,
            StatusKind::Error => Style::Danger,
        }
    }
}

struct Status {
    text: String,
    kind: StatusKind,
    until: Instant,
}

#[derive(Clone, Copy)]
enum InputFlow {
    CredentialService,
    CredentialUsername,
    CredentialPassword,
    TotpService,
    TotpSecret,
}

enum Modal {
    None,
    Input {
        flow: InputFlow,
        title: String,
        prompt: String,
        buffer: Zeroizing<String>,
        secret: bool,
    },
    PasswordChoice,
    ConfirmDelete {
        kind: Section,
        service: String,
    },
}

struct PendingCredential {
    service: Zeroizing<String>,
    username: Zeroizing<String>,
}

struct App {
    session: VaultGuard,
    view: View,
    section: Section,
    selected: usize,
    filter: Zeroizing<String>,
    filter_editing: bool,
    reveal: bool,
    modal: Modal,
    pending_credential: Option<PendingCredential>,
    pending_totp_service: Option<Zeroizing<String>>,
    status: Option<Status>,
}

pub fn run(vault_path: &Path) -> Result<()> {
    if !io::stdin().is_terminal() {
        return Err(anyhow!(
            "full-screen TUI requires a terminal (stdin is not a TTY)"
        ));
    }
    if !io::stderr().is_terminal() {
        return Err(anyhow!(
            "full-screen TUI requires a terminal (stderr is not a TTY)"
        ));
    }
    if !vault_path.try_exists()? {
        return Err(anyhow!(
            "No vault found at {}. Run 'possy init' first.",
            vault_path.display()
        ));
    }
    let master_password = prompt_master_password()?;
    let session = VaultGuard::open(vault_path, master_password.as_str())?;
    drop(master_password);
    let terminal = TerminalGuard::enter()?;
    let app = App::new(session);
    let result = app.run();
    drop(terminal);
    if result.is_ok() {
        if let Err(error) = writeln!(io::stderr().lock(), "Vault locked.") {
            if error.kind() != io::ErrorKind::BrokenPipe {
                return Err(error.into());
            }
        }
    }
    result
}

fn input_modal_labels(flow: InputFlow) -> (&'static str, &'static str, bool) {
    match flow {
        InputFlow::CredentialService => ("Add credential", "Service name", false),
        InputFlow::CredentialUsername => ("Add credential", "Username", false),
        InputFlow::CredentialPassword => ("Add credential", "Password", true),
        InputFlow::TotpService => ("Add TOTP", "Service name", false),
        InputFlow::TotpSecret => ("Add TOTP", "Secret (Base32) or otpauth URI", true),
    }
}

fn input_modal_with_buffer(flow: InputFlow, buffer: Zeroizing<String>) -> Modal {
    let (title, prompt, secret) = input_modal_labels(flow);
    Modal::Input {
        flow,
        title: title.to_string(),
        prompt: prompt.to_string(),
        buffer,
        secret,
    }
}

fn input_modal(flow: InputFlow) -> Modal {
    input_modal_with_buffer(flow, Zeroizing::new(String::new()))
}

fn matches_needle(haystack: &str, needle_lower: &str) -> bool {
    needle_lower.is_empty() || haystack.to_lowercase().contains(needle_lower)
}

fn totp_metadata(entry: &TotpEntry) -> String {
    match (entry.issuer.as_deref(), entry.account.as_deref()) {
        (Some(issuer), Some(account)) if !issuer.is_empty() && !account.is_empty() => {
            format!("{issuer}:{account}")
        }
        (Some(issuer), _) if !issuer.is_empty() => issuer.to_string(),
        (_, Some(account)) if !account.is_empty() => account.to_string(),
        _ => String::new(),
    }
}

impl App {
    fn new(session: VaultGuard) -> Self {
        Self {
            session,
            view: View::Hub,
            section: Section::Passwords,
            selected: 0,
            filter: Zeroizing::new(String::new()),
            filter_editing: false,
            reveal: false,
            modal: Modal::None,
            pending_credential: None,
            pending_totp_service: None,
            status: None,
        }
    }

    fn run(mut self) -> Result<()> {
        let mut dirty = true;
        let mut last_second = totp::current_timestamp().ok();
        let mut last_refresh = Instant::now();
        let mut pending = PendingInput::new();
        loop {
            let now_second = totp::current_timestamp().ok();
            if now_second != last_second {
                last_second = now_second;
                dirty = true;
            }
            if self.clear_expired_status() {
                dirty = true;
            }
            if RESIZE_PENDING.swap(false, Ordering::AcqRel) {
                dirty = true;
            }
            if last_refresh.elapsed() >= REFRESH_INTERVAL {
                if self.refresh_from_disk() {
                    dirty = true;
                }
                last_refresh = Instant::now();
            }
            if dirty {
                let (width, height) = terminal_size();
                let frame = Zeroizing::new(self.render_frame(width, height));
                write_stderr(frame.as_bytes())?;
                dirty = false;
            }
            let timeout = pending.poll_timeout_ms(150);
            if let Some(bytes) = poll_stdin(timeout)? {
                pending.push(&bytes)?;
            }
            for key in pending.drain_keys(Instant::now()) {
                if !self.handle_key(key) {
                    return Ok(());
                }
                dirty = true;
            }
        }
    }

    fn refresh_from_disk(&mut self) -> bool {
        let selected_before = if self.view == View::Detail {
            self.selected_service()
        } else {
            None
        };
        let changed = match self.session.refresh_bounded(Duration::from_millis(10)) {
            Ok(RefreshOutcome::Unchanged) | Ok(RefreshOutcome::Locked) => false,
            Ok(RefreshOutcome::Updated) => {
                if self.view == View::Detail
                    && (selected_before.is_none() || selected_before != self.selected_service())
                {
                    self.view = View::List;
                    self.reveal = false;
                    self.set_status("Selected entry is no longer available.", StatusKind::Error);
                }
                self.ensure_selection();
                true
            }
            Err(error) => {
                self.set_status(format!("Vault refresh failed: {error}"), StatusKind::Error);
                true
            }
        };
        changed
    }

    fn set_status(&mut self, text: impl Into<String>, kind: StatusKind) {
        self.status = Some(Status {
            text: text.into(),
            kind,
            until: Instant::now() + STATUS_TTL,
        });
    }

    fn clear_expired_status(&mut self) -> bool {
        if self
            .status
            .as_ref()
            .is_some_and(|status| Instant::now() >= status.until)
        {
            self.status = None;
            return true;
        }
        false
    }

    fn filtered_indices(&self) -> Vec<usize> {
        let needle = self.filter.trim().to_lowercase();
        match self.section {
            Section::Passwords => self
                .session
                .vault
                .credentials
                .iter()
                .enumerate()
                .filter_map(|(index, credential)| {
                    let haystack = format!("{} {}", credential.service, credential.username);
                    if matches_needle(&haystack, &needle) {
                        Some(index)
                    } else {
                        None
                    }
                })
                .collect(),
            Section::Authenticator => self
                .session
                .vault
                .totps
                .iter()
                .enumerate()
                .filter_map(|(index, entry)| {
                    let metadata = totp_metadata(entry);
                    let haystack = format!("{} {}", entry.service, metadata);
                    if matches_needle(&haystack, &needle) {
                        Some(index)
                    } else {
                        None
                    }
                })
                .collect(),
        }
    }

    fn ensure_selection(&mut self) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }

    fn selected_actual_index(&self) -> Option<usize> {
        self.filtered_indices().get(self.selected).copied()
    }

    fn selected_service(&self) -> Option<String> {
        let index = self.selected_actual_index()?;
        match self.section {
            Section::Passwords => self
                .session
                .vault
                .credentials
                .get(index)
                .map(|credential| credential.service.clone()),
            Section::Authenticator => self
                .session
                .vault
                .totps
                .get(index)
                .map(|entry| entry.service.clone()),
        }
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected = 0;
            return;
        }
        let current = self.selected.min(len - 1);
        if delta < 0 {
            self.selected = current.saturating_sub(delta.unsigned_abs());
        } else {
            self.selected = current.saturating_add(delta.unsigned_abs()).min(len - 1);
        }
        self.reveal = false;
    }

    fn move_page(&mut self, down: bool) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected = 0;
            return;
        }
        let (_, height) = terminal_size();
        let page = height.saturating_sub(6).max(1);
        let current = self.selected.min(len - 1);
        self.selected = if down {
            current.saturating_add(page).min(len - 1)
        } else {
            current.saturating_sub(page)
        };
        self.reveal = false;
    }

    fn move_to(&mut self, end: bool) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected = 0;
        } else {
            self.selected = if end { len - 1 } else { 0 };
        }
        self.reveal = false;
    }

    fn switch_section(&mut self, section: Section) {
        if self.section == section {
            return;
        }
        self.section = section;
        self.selected = 0;
        self.reveal = false;
        self.filter.clear();
        self.filter_editing = false;
    }

    fn open_section(&mut self, section: Section) {
        if self.section != section {
            self.switch_section(section);
        } else {
            self.reveal = false;
            self.filter_editing = false;
        }
        self.view = View::List;
        self.ensure_selection();
    }

    fn toggle_hub_selection(&mut self) {
        let next = self.section.other();
        self.switch_section(next);
    }

    fn toggle_workspace_section(&mut self) {
        let next = self.section.other();
        self.switch_section(next);
        self.view = View::List;
        self.ensure_selection();
    }

    fn open_detail(&mut self) {
        if self.selected_actual_index().is_some() {
            self.reveal = false;
            self.filter_editing = false;
            self.view = View::Detail;
            return;
        }
        let message = match self.section {
            Section::Passwords => "No credential selected.",
            Section::Authenticator => "No TOTP entry selected.",
        };
        self.set_status(message, StatusKind::Error);
    }

    fn go_back(&mut self) {
        match self.view {
            View::Hub => {}
            View::Detail => {
                self.reveal = false;
                self.view = View::List;
            }
            View::List => {
                if self.filter.is_empty() {
                    self.reveal = false;
                    self.filter_editing = false;
                    self.status = None;
                    self.view = View::Hub;
                } else {
                    self.filter.clear();
                    self.selected = 0;
                    self.reveal = false;
                    self.set_status("Filter cleared.", StatusKind::Info);
                }
            }
        }
    }

    fn reveal_from_list(&mut self) {
        if self.section != Section::Passwords {
            return;
        }
        if self.selected_actual_index().is_some() {
            self.view = View::Detail;
            self.reveal = true;
        } else {
            self.set_status("No credential selected.", StatusKind::Error);
        }
    }

    fn handle_key(&mut self, key: Key) -> bool {
        if key == Key::CtrlC {
            return false;
        }
        if self.filter_editing {
            self.handle_filter_key(key);
            return true;
        }
        if !matches!(self.modal, Modal::None) {
            let modal = std::mem::replace(&mut self.modal, Modal::None);
            self.handle_modal_key(modal, key);
            return true;
        }
        self.handle_main_key(key)
    }

    fn handle_filter_key(&mut self, key: Key) {
        match key {
            Key::Enter => {
                self.filter_editing = false;
                self.ensure_selection();
                if !self.filter.is_empty() {
                    let filter = self.filter.to_string();
                    self.set_status(format!("Filter applied: {filter}"), StatusKind::Info);
                }
            }
            Key::Esc => {
                let had_filter = !self.filter.is_empty();
                self.filter.clear();
                self.filter_editing = false;
                self.selected = 0;
                self.reveal = false;
                if had_filter {
                    self.set_status("Filter cleared.", StatusKind::Info);
                }
            }
            Key::Backspace => {
                let _removed = self.filter.pop();
                self.selected = 0;
            }
            Key::CtrlU => {
                self.filter.clear();
                self.selected = 0;
            }
            Key::Char(character) if self.filter.chars().count() < FILTER_LIMIT => {
                self.filter.push(character);
                self.selected = 0;
            }
            _ => {}
        }
    }

    fn handle_main_key(&mut self, key: Key) -> bool {
        if matches!(key, Key::Char('q') | Key::Char('Q')) {
            return false;
        }
        match self.view {
            View::Hub => self.handle_hub_key(key),
            View::List => self.handle_list_key(key),
            View::Detail => self.handle_detail_key(key),
        }
        true
    }

    fn handle_hub_key(&mut self, key: Key) {
        match key {
            Key::Left | Key::Up | Key::Char('h') | Key::Char('k') => {
                self.switch_section(Section::Passwords)
            }
            Key::Right | Key::Down | Key::Char('l') | Key::Char('j') => {
                self.switch_section(Section::Authenticator)
            }
            Key::Tab | Key::BackTab => self.toggle_hub_selection(),
            Key::Enter => self.open_section(self.section),
            Key::Char('1') | Key::Char('p') | Key::Char('P') => {
                self.open_section(Section::Passwords)
            }
            Key::Char('2') | Key::Char('a') | Key::Char('A') => {
                self.open_section(Section::Authenticator)
            }
            _ => {}
        }
    }

    fn handle_list_key(&mut self, key: Key) {
        match key {
            Key::Enter => self.open_detail(),
            Key::Tab | Key::BackTab | Key::Left | Key::Right => self.toggle_workspace_section(),
            Key::Char('1') => self.open_section(Section::Passwords),
            Key::Char('2') => self.open_section(Section::Authenticator),
            Key::Up | Key::Char('k') => self.move_selection(-1),
            Key::Down | Key::Char('j') => self.move_selection(1),
            Key::PageUp => self.move_page(false),
            Key::PageDown => self.move_page(true),
            Key::Home => self.move_to(false),
            Key::End => self.move_to(true),
            Key::Char('a') => self.open_add(),
            Key::Char('c') => self.copy_selected(),
            Key::Char('r') => self.reveal_from_list(),
            Key::Char('d') => self.request_delete(),
            Key::Char('/') => {
                self.filter_editing = true;
                self.reveal = false;
                self.selected = 0;
            }
            Key::Esc => self.go_back(),
            _ => {}
        }
    }

    fn handle_detail_key(&mut self, key: Key) {
        match key {
            Key::Tab | Key::BackTab | Key::Left | Key::Right => self.toggle_workspace_section(),
            Key::Char('1') => self.open_section(Section::Passwords),
            Key::Char('2') => self.open_section(Section::Authenticator),
            Key::Up | Key::Char('k') => self.move_selection(-1),
            Key::Down | Key::Char('j') => self.move_selection(1),
            Key::PageUp => self.move_page(false),
            Key::PageDown => self.move_page(true),
            Key::Home => self.move_to(false),
            Key::End => self.move_to(true),
            Key::Char('a') => self.open_add(),
            Key::Char('c') => self.copy_selected(),
            Key::Char('r') => self.toggle_reveal(),
            Key::Char('d') => self.request_delete(),
            Key::Char('/') => {
                self.reveal = false;
                self.filter_editing = true;
                self.selected = 0;
                self.view = View::List;
            }
            Key::Esc => self.go_back(),
            _ => {}
        }
    }

    fn handle_modal_key(&mut self, modal: Modal, key: Key) {
        match modal {
            Modal::None => {}
            Modal::Input {
                flow,
                title,
                prompt,
                mut buffer,
                secret,
            } => match key {
                Key::Enter => self.submit_input(flow, buffer),
                Key::Esc => {
                    self.pending_credential = None;
                    self.pending_totp_service = None;
                    self.set_status("Cancelled.", StatusKind::Info);
                }
                Key::Backspace => {
                    let _removed = buffer.pop();
                    self.modal = Modal::Input {
                        flow,
                        title,
                        prompt,
                        buffer,
                        secret,
                    };
                }
                Key::CtrlU => {
                    buffer.clear();
                    self.modal = Modal::Input {
                        flow,
                        title,
                        prompt,
                        buffer,
                        secret,
                    };
                }
                Key::Char(character) => {
                    if buffer.chars().count() < INPUT_LIMIT {
                        buffer.push(character);
                    }
                    self.modal = Modal::Input {
                        flow,
                        title,
                        prompt,
                        buffer,
                        secret,
                    };
                }
                _ => {
                    self.modal = Modal::Input {
                        flow,
                        title,
                        prompt,
                        buffer,
                        secret,
                    };
                }
            },
            Modal::PasswordChoice => match key {
                Key::Char('g') | Key::Char('G') => {
                    let Some(pending) = self.pending_credential.as_ref() else {
                        self.set_status("Nothing to add.", StatusKind::Error);
                        return;
                    };
                    let service = pending.service.to_string();
                    let username = pending.username.to_string();
                    match generate_secure_password() {
                        Ok(password) => {
                            if self.save_credential(&service, &username, password.as_str(), true) {
                                self.pending_credential = None;
                            } else {
                                self.modal = Modal::PasswordChoice;
                            }
                        }
                        Err(error) => {
                            self.set_status(
                                format!("Password generation failed: {error}"),
                                StatusKind::Error,
                            );
                            self.modal = Modal::PasswordChoice;
                        }
                    }
                }
                Key::Char('m') | Key::Char('M') => {
                    if self.pending_credential.is_some() {
                        self.modal = input_modal(InputFlow::CredentialPassword);
                    } else {
                        self.set_status("Nothing to add.", StatusKind::Error);
                    }
                }
                Key::Esc => {
                    self.pending_credential = None;
                    self.set_status("Cancelled.", StatusKind::Info);
                }
                _ => self.modal = Modal::PasswordChoice,
            },
            Modal::ConfirmDelete { kind, service } => match key {
                Key::Char('y') | Key::Char('Y') => self.confirm_delete(kind, &service),
                Key::Char('n') | Key::Char('N') | Key::Esc => {
                    let message = match kind {
                        Section::Passwords => "Deletion cancelled.",
                        Section::Authenticator => "Removal cancelled.",
                    };
                    self.set_status(message, StatusKind::Info);
                }
                _ => self.modal = Modal::ConfirmDelete { kind, service },
            },
        }
    }

    fn open_add(&mut self) {
        self.reveal = false;
        self.filter_editing = false;
        self.modal = match self.section {
            Section::Passwords => input_modal(InputFlow::CredentialService),
            Section::Authenticator => input_modal(InputFlow::TotpService),
        };
    }

    fn submit_input(&mut self, flow: InputFlow, buffer: Zeroizing<String>) {
        match flow {
            InputFlow::CredentialService => {
                let service = buffer.trim().to_string();
                if service.is_empty() {
                    self.set_status("Service name must not be empty.", StatusKind::Error);
                    self.modal = input_modal_with_buffer(flow, buffer);
                    return;
                }
                self.pending_credential = Some(PendingCredential {
                    service: Zeroizing::new(service),
                    username: Zeroizing::new(String::new()),
                });
                self.modal = input_modal(InputFlow::CredentialUsername);
            }
            InputFlow::CredentialUsername => {
                if let Some(pending) = self.pending_credential.as_mut() {
                    pending.username = buffer;
                    self.modal = Modal::PasswordChoice;
                } else {
                    self.set_status("Credential entry state lost.", StatusKind::Error);
                }
            }
            InputFlow::CredentialPassword => {
                if buffer.is_empty() {
                    self.set_status("Password must not be empty.", StatusKind::Error);
                    self.modal = input_modal_with_buffer(flow, buffer);
                    return;
                }
                let Some(pending) = self.pending_credential.as_ref() else {
                    self.set_status("Credential entry state lost.", StatusKind::Error);
                    return;
                };
                let service = pending.service.to_string();
                let username = pending.username.to_string();
                if self.save_credential(&service, &username, buffer.as_str(), false) {
                    self.pending_credential = None;
                } else {
                    self.modal = input_modal_with_buffer(flow, buffer);
                }
            }
            InputFlow::TotpService => {
                let service = buffer.trim().to_string();
                if service.is_empty() {
                    self.set_status("Service name must not be empty.", StatusKind::Error);
                    self.modal = input_modal_with_buffer(flow, buffer);
                    return;
                }
                self.pending_totp_service = Some(Zeroizing::new(service));
                self.modal = input_modal(InputFlow::TotpSecret);
            }
            InputFlow::TotpSecret => {
                let Some(service) = self
                    .pending_totp_service
                    .as_ref()
                    .map(|value| value.to_string())
                else {
                    self.set_status("TOTP entry state lost.", StatusKind::Error);
                    return;
                };
                let mut config = match totp::parse_secret_or_uri(buffer.as_str()) {
                    Ok(config) => config,
                    Err(error) => {
                        self.set_status(format!("Failed to add TOTP: {error}"), StatusKind::Error);
                        self.modal = input_modal_with_buffer(flow, buffer);
                        return;
                    }
                };
                let entry = TotpEntry {
                    service: service.clone(),
                    digits: config.digits,
                    period: config.period,
                    algorithm: config.algorithm,
                    issuer: config.issuer.take(),
                    account: config.account.take(),
                    secret: std::mem::take(&mut config.secret),
                };
                let result = self.session.mutate(|vault| {
                    if vault
                        .totps
                        .iter()
                        .any(|existing| existing.service == service)
                    {
                        return Err(anyhow!("TOTP already configured for service '{service}'"));
                    }
                    vault.totps.push(entry);
                    Ok(())
                });
                match result {
                    Ok(()) => {
                        self.pending_totp_service = None;
                        self.section = Section::Authenticator;
                        self.filter.clear();
                        self.filter_editing = false;
                        self.reveal = false;
                        self.select_service(&service);
                        self.view = View::Detail;
                        self.set_status(
                            format!("TOTP added for '{service}'."),
                            StatusKind::Success,
                        );
                    }
                    Err(error) => {
                        self.set_status(format!("Failed to add TOTP: {error}"), StatusKind::Error);
                        self.modal = input_modal_with_buffer(flow, buffer);
                    }
                }
            }
        }
    }

    fn save_credential(
        &mut self,
        service: &str,
        username: &str,
        password: &str,
        generated: bool,
    ) -> bool {
        let credential = Credential {
            service: service.to_string(),
            username: username.to_string(),
            password: password.to_string(),
        };
        let result = self.session.mutate(|vault| {
            if vault
                .credentials
                .iter()
                .any(|existing| existing.service == service)
            {
                return Err(anyhow!("Service '{service}' already exists"));
            }
            vault.credentials.push(credential);
            Ok(())
        });
        match result {
            Ok(()) => {
                self.section = Section::Passwords;
                self.filter.clear();
                self.filter_editing = false;
                self.reveal = false;
                self.select_service(service);
                self.view = View::Detail;
                let message = if generated {
                    format!("Generated password saved for '{service}' (press c to copy).")
                } else {
                    format!("Credential saved for '{service}'.")
                };
                self.set_status(message, StatusKind::Success);
                true
            }
            Err(error) => {
                self.set_status(format!("Save failed: {error}"), StatusKind::Error);
                false
            }
        }
    }

    fn select_service(&mut self, service: &str) {
        self.ensure_selection();
        let indices = self.filtered_indices();
        let mut position = None;
        for (pos, &index) in indices.iter().enumerate() {
            let matched = match self.section {
                Section::Passwords => self
                    .session
                    .vault
                    .credentials
                    .get(index)
                    .is_some_and(|credential| credential.service == service),
                Section::Authenticator => self
                    .session
                    .vault
                    .totps
                    .get(index)
                    .is_some_and(|entry| entry.service == service),
            };
            if matched {
                position = Some(pos);
                break;
            }
        }
        self.selected = position.unwrap_or(0);
    }

    fn toggle_reveal(&mut self) {
        if self.section != Section::Passwords {
            return;
        }
        if self.selected_actual_index().is_some() {
            self.reveal = !self.reveal;
        } else {
            self.set_status("No credential selected.", StatusKind::Error);
        }
    }

    fn request_delete(&mut self) {
        match self.selected_service() {
            Some(service) => {
                self.reveal = false;
                self.modal = Modal::ConfirmDelete {
                    kind: self.section,
                    service,
                };
            }
            None => {
                let message = match self.section {
                    Section::Passwords => "No credential selected.",
                    Section::Authenticator => "No TOTP entry selected.",
                };
                self.set_status(message, StatusKind::Error);
            }
        }
    }

    fn confirm_delete(&mut self, kind: Section, service: &str) {
        let result = match kind {
            Section::Passwords => self.session.mutate(|vault| {
                let index = vault
                    .credentials
                    .iter()
                    .position(|credential| credential.service == service)
                    .ok_or_else(|| anyhow!("Service '{service}' not found"))?;
                vault.credentials.remove(index);
                Ok(())
            }),
            Section::Authenticator => self.session.mutate(|vault| {
                let index = vault
                    .totps
                    .iter()
                    .position(|entry| entry.service == service)
                    .ok_or_else(|| anyhow!("No TOTP configured for service '{service}'"))?;
                vault.totps.remove(index);
                Ok(())
            }),
        };
        match result {
            Ok(()) => {
                self.reveal = false;
                if self.view == View::Detail {
                    self.view = View::List;
                }
                self.ensure_selection();
                let message = match kind {
                    Section::Passwords => format!("Credential deleted for '{service}'."),
                    Section::Authenticator => format!("TOTP removed for '{service}'."),
                };
                self.set_status(message, StatusKind::Success);
            }
            Err(error) => self.set_status(format!("Delete failed: {error}"), StatusKind::Error),
        }
    }

    fn copy_selected(&mut self) {
        let result = match self.section {
            Section::Passwords => (|| -> Result<String> {
                let index = self
                    .selected_actual_index()
                    .ok_or_else(|| anyhow!("No credential selected"))?;
                let credential = self
                    .session
                    .vault
                    .credentials
                    .get(index)
                    .ok_or_else(|| anyhow!("No credential selected"))?;
                let service = credential.service.clone();
                copy_to_clipboard(&credential.password)?;
                Ok(format!("Password for '{service}' copied."))
            })(),
            Section::Authenticator => (|| -> Result<String> {
                let index = self
                    .selected_actual_index()
                    .ok_or_else(|| anyhow!("No TOTP entry selected"))?;
                let entry = self
                    .session
                    .vault
                    .totps
                    .get(index)
                    .ok_or_else(|| anyhow!("No TOTP entry selected"))?;
                let service = entry.service.clone();
                let now = totp::current_timestamp()?;
                let code = Zeroizing::new(entry.totp_at(now)?);
                let remaining = totp::remaining_seconds(entry.period, now)?;
                copy_to_clipboard(code.as_str())?;
                Ok(format!(
                    "TOTP code for '{service}' copied (expires in {remaining}s)."
                ))
            })(),
        };
        match result {
            Ok(message) => self.set_status(message, StatusKind::Success),
            Err(error) => self.set_status(format!("Copy failed: {error}"), StatusKind::Error),
        }
    }

    fn render_frame(&self, width: usize, height: usize) -> String {
        self.render_frame_with_mode(width, height, ColorMode::detect())
    }

    fn render_frame_with_mode(&self, width: usize, height: usize, mode: ColorMode) -> String {
        let mut canvas = Canvas::new(width.max(1), height.max(1), mode);
        self.draw(&mut canvas);
        canvas.render()
    }

    fn draw(&self, canvas: &mut Canvas) {
        let width = canvas.width;
        let height = canvas.height;
        if width < MIN_WIDTH || height < MIN_HEIGHT {
            canvas.fill_rect(0, 0, width, height, Style::Base);
            let message = format!("Terminal too small (need {MIN_WIDTH}x{MIN_HEIGHT})");
            canvas.put(
                1,
                height / 2,
                &message,
                Style::Danger,
                width.saturating_sub(2),
            );
            return;
        }
        canvas.fill_rect(0, 0, width, height, Style::Base);
        if self.view == View::Hub {
            self.draw_hub(canvas);
        } else {
            self.draw_workspace(canvas);
        }
        self.draw_modal(canvas);
    }

    fn draw_hub(&self, canvas: &mut Canvas) {
        let width = canvas.width;
        let height = canvas.height;
        let footer_row = height.saturating_sub(1);
        let body_height = footer_row;
        let side_by_side = width >= HUB_SIDE_BY_SIDE_MIN_WIDTH;
        let cards_height = if side_by_side {
            HUB_CARD_HEIGHT
        } else {
            HUB_CARD_HEIGHT.saturating_mul(2).saturating_add(1)
        };
        let logo_rows = HUB_LOGO_ROWS.len();
        let show_logo = width >= HUB_LOGO_MIN_WIDTH
            && body_height
                >= logo_rows
                    .saturating_add(HUB_LOGO_CARD_GAP)
                    .saturating_add(cards_height)
                    .saturating_add(HUB_LOGO_MIN_PADDING.saturating_mul(2));
        let header_height = if show_logo { logo_rows } else { 1 };
        let header_gap = if show_logo { HUB_LOGO_CARD_GAP } else { 1 };
        let content_height = header_height
            .saturating_add(header_gap)
            .saturating_add(cards_height);
        let start_y = body_height.saturating_sub(content_height) / 2;
        if show_logo {
            draw_hub_logo(canvas, start_y, width);
        } else {
            put_centered(canvas, start_y, "possy", Style::Logo, width);
        }
        let cards_y = start_y
            .saturating_add(header_height)
            .saturating_add(header_gap);
        let available_width = width.saturating_sub(HUB_HORIZONTAL_MARGIN.saturating_mul(2));
        if side_by_side {
            let card_width =
                (available_width.saturating_sub(HUB_CARD_GAP) / 2).min(HUB_CARD_MAX_WIDTH);
            let group_width = card_width.saturating_mul(2).saturating_add(HUB_CARD_GAP);
            let left_x = width.saturating_sub(group_width) / 2;
            let right_x = left_x
                .saturating_add(card_width)
                .saturating_add(HUB_CARD_GAP);
            self.draw_hub_card(canvas, left_x, cards_y, card_width, Section::Passwords);
            self.draw_hub_card(canvas, right_x, cards_y, card_width, Section::Authenticator);
        } else {
            let card_width = available_width.min(HUB_STACKED_CARD_MAX_WIDTH);
            let card_x = width.saturating_sub(card_width) / 2;
            self.draw_hub_card(canvas, card_x, cards_y, card_width, Section::Passwords);
            self.draw_hub_card(
                canvas,
                card_x,
                cards_y.saturating_add(HUB_CARD_HEIGHT).saturating_add(1),
                card_width,
                Section::Authenticator,
            );
        }
        let cards_end = cards_y.saturating_add(cards_height);
        let status_row = footer_row.saturating_sub(1);
        if cards_end <= status_row {
            self.draw_status(canvas, status_row);
        }
        canvas.fill_rect(0, footer_row, width, 1, Style::Footer);
        let hints = if width >= 66 {
            "←/→ h/l Tab choose  ·  Enter open  ·  1/p 2/a open  ·  q lock"
        } else {
            "←/→ h/l Tab  1/p 2/a  Enter  q lock"
        };
        put_centered(canvas, footer_row, hints, Style::Footer, width);
    }

    fn draw_hub_card(
        &self,
        canvas: &mut Canvas,
        x: usize,
        y: usize,
        width: usize,
        section: Section,
    ) {
        if width < 12 {
            return;
        }
        let selected = self.section == section;
        let background = if selected {
            Style::PanelSelected
        } else {
            Style::Panel
        };
        let frame_style = if selected {
            Style::PanelSelectedBorder
        } else {
            Style::PanelQuietBorder
        };
        let title_style = if selected {
            Style::PanelSelectedStrong
        } else {
            Style::PanelStrong
        };
        canvas.fill_rect(x, y, width, HUB_CARD_HEIGHT, background);
        let top_frame = "▔".repeat(width);
        let bottom_frame = "▁".repeat(width);
        canvas.put(x, y, &top_frame, frame_style, width);
        canvas.put(
            x,
            y.saturating_add(HUB_CARD_HEIGHT).saturating_sub(1),
            &bottom_frame,
            frame_style,
            width,
        );
        let marker_width: usize = 2;
        let max_label_width = Section::Passwords
            .label()
            .len()
            .max(Section::Authenticator.label().len());
        let content_width = marker_width.saturating_add(max_label_width);
        let inner_width = width.saturating_sub(1);
        let content_x = x
            .saturating_add(1)
            .saturating_add(inner_width.saturating_sub(content_width) / 2);
        let label_x = content_x.saturating_add(marker_width);
        let content_row = y.saturating_add(1);
        if selected {
            let accent_style = Style::PanelSelectedAccent;
            for row in y..y.saturating_add(HUB_CARD_HEIGHT) {
                canvas.put(x, row, "┃", accent_style, 1);
            }
            canvas.put(content_x, content_row, "▸", accent_style, 1);
        }
        canvas.put(
            label_x,
            content_row,
            section.label(),
            title_style,
            width.saturating_sub(label_x.saturating_sub(x)),
        );
    }

    fn draw_status(&self, canvas: &mut Canvas, row: usize) {
        if row >= canvas.height {
            return;
        }
        canvas.fill_rect(0, row, canvas.width, 1, Style::Base);
        if let Some(status) = &self.status {
            canvas.put(
                1,
                row,
                &status.text,
                status.kind.style(),
                canvas.width.saturating_sub(2),
            );
        }
    }

    fn draw_workspace(&self, canvas: &mut Canvas) {
        let width = canvas.width;
        let height = canvas.height;
        canvas.fill_rect(0, 0, width, 1, Style::Header);
        let view_label = match self.view {
            View::List => "List",
            View::Detail => "Details",
            View::Hub => "Home",
        };
        let header = format!(
            " possy | vault: unlocked | {} | {}",
            self.section.label(),
            view_label
        );
        canvas.put(0, 0, &header, Style::Header, width);
        let separator = "─".repeat(width);
        canvas.put(0, 1, &separator, Style::HeaderRule, width);
        let body_top = 2;
        let body_bottom = height.saturating_sub(2);
        if body_bottom > body_top {
            let body_height = body_bottom - body_top;
            match self.view {
                View::List => {
                    self.draw_list(canvas, 1, body_top, width.saturating_sub(2), body_height)
                }
                View::Detail => {
                    self.draw_details(canvas, 1, body_top, width.saturating_sub(2), body_height)
                }
                View::Hub => {}
            }
        }
        let status_row = height.saturating_sub(2);
        self.draw_status(canvas, status_row);
        let footer_row = height.saturating_sub(1);
        canvas.fill_rect(0, footer_row, width, 1, Style::Footer);
        canvas.put(
            1,
            footer_row,
            self.footer_hints(),
            Style::Footer,
            width.saturating_sub(2),
        );
    }

    fn footer_hints(&self) -> &'static str {
        if self.filter_editing {
            return "Type to filter | Enter apply | Esc clear | Ctrl+C lock & quit";
        }
        match (self.view, self.section) {
            (View::List, Section::Passwords) => {
                "Enter open | a add | c copy | r reveal | d delete | / filter | Tab switch | Esc back | q quit"
            }
            (View::List, Section::Authenticator) => {
                "Enter open | a add | c copy code | d remove | / filter | Tab switch | Esc back | q quit"
            }
            (View::Detail, Section::Passwords) => {
                "r reveal/hide | c copy | d delete | / filter | Tab switch | Esc back | q lock & quit"
            }
            (View::Detail, Section::Authenticator) => {
                "c copy code | d remove | / filter | Tab switch | Esc back | q lock & quit"
            }
            (View::Hub, _) => "←/→ h/l Tab  Enter  q lock",
        }
    }

    fn draw_list(&self, canvas: &mut Canvas, x: usize, y: usize, width: usize, height: usize) {
        if width < 4 || height == 0 {
            return;
        }
        let indices = self.filtered_indices();
        let total = match self.section {
            Section::Passwords => self.session.vault.credentials.len(),
            Section::Authenticator => self.session.vault.totps.len(),
        };
        let title = match self.section {
            Section::Passwords => format!(" Credentials ({}/{}) ", indices.len(), total),
            Section::Authenticator => format!(" TOTP entries ({}/{}) ", indices.len(), total),
        };
        canvas.put(x, y, &title, Style::Strong, width);
        let mut row = y.saturating_add(1);
        let show_filter = self.filter_editing || !self.filter.is_empty();
        if show_filter && row < y.saturating_add(height) {
            let prefix = if self.filter_editing { "/" } else { "Filter: " };
            let mut line = String::with_capacity(prefix.len() + self.filter.len() + 1);
            line.push_str(prefix);
            line.push_str(self.filter.as_str());
            if self.filter_editing {
                line.push('_');
            }
            canvas.put(x + 1, row, &line, Style::Accent, width.saturating_sub(1));
            row = row.saturating_add(1);
        }
        if row >= y.saturating_add(height) {
            return;
        }
        if indices.is_empty() {
            let message = if total == 0 {
                match self.section {
                    Section::Passwords => "No credentials stored. Press 'a' to add.",
                    Section::Authenticator => "No TOTP entries stored. Press 'a' to add.",
                }
            } else {
                "No entries match the filter."
            };
            canvas.put(x + 1, row, message, Style::Muted, width.saturating_sub(1));
            return;
        }
        let visible = y.saturating_add(height).saturating_sub(row);
        let start = if self.selected >= visible {
            self.selected + 1 - visible
        } else {
            0
        };
        for (offset, &actual) in indices.iter().skip(start).take(visible).enumerate() {
            let position = start + offset;
            let row_y = row + offset;
            let selected = position == self.selected;
            if selected {
                canvas.fill_rect(x, row_y, width, 1, Style::PanelSelected);
            }
            let prefix = if selected { "> " } else { "  " };
            let prefix_style = if selected {
                Style::PanelSelectedAccent
            } else {
                Style::Muted
            };
            canvas.put(x, row_y, prefix, prefix_style, 2);
            let content_x = x + 2;
            let available = width.saturating_sub(3);
            if available == 0 {
                continue;
            }
            let (label, secondary) = match self.section {
                Section::Passwords => match self.session.vault.credentials.get(actual) {
                    Some(credential) => (credential.service.clone(), credential.username.clone()),
                    None => continue,
                },
                Section::Authenticator => match self.session.vault.totps.get(actual) {
                    Some(entry) => (entry.service.clone(), totp_metadata(entry)),
                    None => continue,
                },
            };
            let line = if secondary.is_empty() {
                label
            } else {
                format!("{label} ({secondary})")
            };
            let label_style = if selected {
                Style::PanelSelectedStrong
            } else {
                Style::Strong
            };
            canvas.put(content_x, row_y, &line, label_style, available);
        }
    }

    fn draw_details(&self, canvas: &mut Canvas, x: usize, y: usize, width: usize, height: usize) {
        if width < 8 || height == 0 {
            return;
        }
        match self.section {
            Section::Passwords => self.draw_credential_details(canvas, x, y, width, height),
            Section::Authenticator => self.draw_totp_details(canvas, x, y, width, height),
        }
    }

    fn draw_credential_details(
        &self,
        canvas: &mut Canvas,
        x: usize,
        y: usize,
        width: usize,
        height: usize,
    ) {
        canvas.put(x, y, " Credential ", Style::Strong, width);
        let end = y.saturating_add(height);
        let Some(index) = self.selected_actual_index() else {
            let message = if self.session.vault.credentials.is_empty() {
                "No credentials stored. Press 'a' to add."
            } else {
                "No credential matches the filter."
            };
            if y.saturating_add(1) < end {
                canvas.put(x + 1, y + 1, message, Style::Muted, width.saturating_sub(1));
            }
            return;
        };
        let Some(credential) = self.session.vault.credentials.get(index) else {
            return;
        };
        let mut row = y.saturating_add(1);
        if row < end {
            draw_field(
                canvas,
                x,
                row,
                width,
                "Service:",
                &credential.service,
                Style::Base,
            );
            row = row.saturating_add(1);
        }
        if row < end {
            draw_field(
                canvas,
                x,
                row,
                width,
                "Username:",
                &credential.username,
                Style::Base,
            );
            row = row.saturating_add(1);
        }
        row = row.saturating_add(1);
        if row < end {
            if self.reveal {
                draw_field(
                    canvas,
                    x,
                    row,
                    width,
                    "Password:",
                    &credential.password,
                    Style::Accent,
                );
            } else {
                draw_field(
                    canvas,
                    x,
                    row,
                    width,
                    "Password:",
                    "******** (hidden)",
                    Style::Muted,
                );
            }
            row = row.saturating_add(1);
        }
        if self.reveal && row < end {
            canvas.put(
                x + 1,
                row,
                "Password revealed. Press r to hide.",
                Style::Muted,
                width.saturating_sub(1),
            );
            row = row.saturating_add(1);
        }
        row = row.saturating_add(1);
        if row < end {
            canvas.put(
                x + 1,
                row,
                "r reveal/hide   c copy   d delete",
                Style::Muted,
                width.saturating_sub(1),
            );
        }
    }

    fn draw_totp_details(
        &self,
        canvas: &mut Canvas,
        x: usize,
        y: usize,
        width: usize,
        height: usize,
    ) {
        canvas.put(x, y, " TOTP ", Style::Strong, width);
        let end = y.saturating_add(height);
        let Some(index) = self.selected_actual_index() else {
            let message = if self.session.vault.totps.is_empty() {
                "No TOTP entries stored. Press 'a' to add."
            } else {
                "No TOTP entry matches the filter."
            };
            if y.saturating_add(1) < end {
                canvas.put(x + 1, y + 1, message, Style::Muted, width.saturating_sub(1));
            }
            return;
        };
        let Some(entry) = self.session.vault.totps.get(index) else {
            return;
        };
        let output = (|| -> Result<(Zeroizing<String>, u64)> {
            let now = totp::current_timestamp()?;
            let code = Zeroizing::new(entry.totp_at(now)?);
            let remaining = totp::remaining_seconds(entry.period, now)?;
            Ok((code, remaining))
        })();
        let mut row = y.saturating_add(1);
        if row < end {
            draw_field(
                canvas,
                x,
                row,
                width,
                "Service:",
                &entry.service,
                Style::Base,
            );
            row = row.saturating_add(1);
        }
        match &output {
            Ok((code, remaining)) => {
                if row < end {
                    draw_field(canvas, x, row, width, "Code:", code.as_str(), Style::Accent);
                    row = row.saturating_add(1);
                }
                if row < end {
                    let expires = format!("{remaining}s");
                    draw_field(canvas, x, row, width, "Expires:", &expires, Style::Strong);
                    row = row.saturating_add(1);
                }
                if row < end {
                    let bar_width = width.saturating_sub(4).clamp(1, 30);
                    let bar_width_u64 = u64::try_from(bar_width).unwrap_or(1);
                    let filled =
                        usize::try_from(remaining.saturating_mul(bar_width_u64) / entry.period)
                            .unwrap_or(0)
                            .min(bar_width);
                    let bar = format!(
                        "[{}{}]",
                        "#".repeat(filled),
                        "-".repeat(bar_width.saturating_sub(filled))
                    );
                    canvas.put(x + 1, row, &bar, Style::Accent, width.saturating_sub(1));
                    row = row.saturating_add(1);
                }
            }
            Err(error) => {
                if row < end {
                    let message = format!("TOTP error: {error}");
                    canvas.put(x + 1, row, &message, Style::Danger, width.saturating_sub(1));
                    row = row.saturating_add(1);
                }
            }
        }
        row = row.saturating_add(1);
        if row < end {
            let issuer = entry.issuer.as_deref().unwrap_or("-");
            draw_field(canvas, x, row, width, "Issuer:", issuer, Style::Base);
            row = row.saturating_add(1);
        }
        if row < end {
            let account = entry.account.as_deref().unwrap_or("-");
            draw_field(canvas, x, row, width, "Account:", account, Style::Base);
            row = row.saturating_add(1);
        }
        if row < end {
            let algorithm = match entry.algorithm {
                totp::Algorithm::Sha1 => "SHA1",
                totp::Algorithm::Sha256 => "SHA256",
                totp::Algorithm::Sha512 => "SHA512",
            };
            draw_field(canvas, x, row, width, "Algorithm:", algorithm, Style::Base);
            row = row.saturating_add(1);
        }
        if row < end {
            let period = format!("{}s", entry.period);
            draw_field(canvas, x, row, width, "Period:", &period, Style::Base);
            row = row.saturating_add(1);
        }
        if row < end {
            let digits = format!("{}", entry.digits);
            draw_field(canvas, x, row, width, "Digits:", &digits, Style::Base);
            row = row.saturating_add(1);
        }
        row = row.saturating_add(1);
        if row < end {
            canvas.put(
                x + 1,
                row,
                "c copy code   d delete",
                Style::Muted,
                width.saturating_sub(1),
            );
        }
    }

    fn draw_modal(&self, canvas: &mut Canvas) {
        let (title, lines, hints): (String, Vec<(String, Style)>, &'static str) = match &self.modal
        {
            Modal::None => return,
            Modal::Input {
                title,
                prompt,
                buffer,
                secret,
                ..
            } => {
                let field_width = canvas.width.saturating_sub(8).clamp(1, 60);
                let visible = display_input(buffer.as_str(), *secret, field_width);
                (
                    title.clone(),
                    vec![
                        (format!("{prompt}:"), Style::Panel),
                        (format!("> {visible}"), Style::PanelAccent),
                    ],
                    "Enter confirm   Esc cancel   Ctrl+U clear",
                )
            }
            Modal::PasswordChoice => {
                let account = match self.pending_credential.as_ref() {
                    Some(pending) => format!(
                        "{} ({})",
                        pending.username.as_str(),
                        pending.service.as_str()
                    ),
                    None => "new credential".to_string(),
                };
                (
                    "Add credential".to_string(),
                    vec![
                        (format!("Set password for {account}:"), Style::Panel),
                        (
                            "[g] Generate a secure random password".to_string(),
                            Style::PanelAccent,
                        ),
                        (
                            "[m] Enter a password manually".to_string(),
                            Style::PanelAccent,
                        ),
                    ],
                    "g generate   m manual   Esc cancel",
                )
            }
            Modal::ConfirmDelete { kind, service } => {
                let (title, action) = match kind {
                    Section::Passwords => ("Confirm deletion", "Delete credential for"),
                    Section::Authenticator => ("Confirm removal", "Remove TOTP for"),
                };
                (
                    title.to_string(),
                    vec![
                        (format!("{action} '{service}'?"), Style::Panel),
                        (
                            "This action cannot be undone.".to_string(),
                            Style::PanelMuted,
                        ),
                    ],
                    "y confirm   n / Esc cancel",
                )
            }
        };
        let mut desired_width = UnicodeWidthStr::width(title.as_str()).saturating_add(6);
        for (text, _) in &lines {
            desired_width =
                desired_width.max(UnicodeWidthStr::width(text.as_str()).saturating_add(4));
        }
        desired_width = desired_width
            .max(UnicodeWidthStr::width(hints).saturating_add(4))
            .max(36);
        let box_width = desired_width
            .min(canvas.width.saturating_sub(4))
            .max(20)
            .min(canvas.width);
        let box_height = lines.len().saturating_add(4).min(canvas.height);
        let box_x = canvas.width.saturating_sub(box_width) / 2;
        let box_y = canvas.height.saturating_sub(box_height) / 2;
        canvas.fill_rect(box_x, box_y, box_width, box_height, Style::Panel);
        let inner_width = box_width.saturating_sub(2);
        let horizontal = "─".repeat(inner_width);
        let top = format!("╭{horizontal}╮");
        let bottom_border = format!("╰{horizontal}╯");
        canvas.put(box_x, box_y, &top, Style::PanelBorder, box_width);
        let bottom = box_y + box_height - 1;
        for offset in 1..box_height.saturating_sub(1) {
            let row = box_y + offset;
            canvas.put(box_x, row, "│", Style::PanelBorder, 1);
            canvas.put(box_x + box_width - 1, row, "│", Style::PanelBorder, 1);
        }
        canvas.put(box_x, bottom, &bottom_border, Style::PanelBorder, box_width);
        let title_text = format!(" {title} ");
        canvas.put(
            box_x + 2,
            box_y,
            &title_text,
            Style::PanelStrong,
            box_width.saturating_sub(4),
        );
        for (offset, (text, style)) in lines.iter().enumerate() {
            let row = box_y.saturating_add(1).saturating_add(offset);
            if row >= bottom {
                break;
            }
            canvas.put(box_x + 2, row, text, *style, box_width.saturating_sub(4));
        }
        let hint_row = bottom.saturating_sub(1);
        canvas.put(
            box_x + 2,
            hint_row,
            hints,
            Style::PanelMuted,
            box_width.saturating_sub(4),
        );
    }
}

fn put_centered(canvas: &mut Canvas, row: usize, text: &str, style: Style, width: usize) {
    put_centered_in(canvas, 0, row, text, style, width);
}

fn put_centered_in(
    canvas: &mut Canvas,
    x: usize,
    row: usize,
    text: &str,
    style: Style,
    width: usize,
) {
    let text_width = UnicodeWidthStr::width(text);
    let offset = width.saturating_sub(text_width) / 2;
    canvas.put(
        x.saturating_add(offset),
        row,
        text,
        style,
        width.saturating_sub(offset),
    );
}

fn draw_hub_logo(canvas: &mut Canvas, y: usize, width: usize) {
    let x = width.saturating_sub(HUB_LOGO_WIDTH) / 2;
    for (row, line) in HUB_LOGO_ROWS.iter().enumerate() {
        canvas.put(x, y.saturating_add(row), line, Style::Logo, HUB_LOGO_WIDTH);
    }
}

fn draw_field(
    canvas: &mut Canvas,
    x: usize,
    row: usize,
    width: usize,
    label: &str,
    value: &str,
    style: Style,
) {
    if width <= FIELD_LABEL_WIDTH + 2 {
        return;
    }
    let label_x = x + 1;
    let label_width = FIELD_LABEL_WIDTH.min(width.saturating_sub(2));
    canvas.put(label_x, row, label, Style::Muted, label_width);
    let value_x = label_x + label_width + 1;
    let panel_end = x.saturating_add(width).saturating_sub(1);
    if value_x < panel_end {
        canvas.put(
            value_x,
            row,
            value,
            style,
            panel_end.saturating_sub(value_x),
        );
    }
}

fn display_input(buffer: &str, secret: bool, max_columns: usize) -> String {
    let width = max_columns.max(1);
    let budget = width.saturating_sub(1);
    let mut output = String::new();
    if secret {
        let count = buffer.chars().count().min(budget);
        output.extend(std::iter::repeat_n('*', count));
    } else {
        let mut characters = Vec::new();
        let mut used: usize = 0;
        for character in buffer.chars().rev() {
            let character_width = UnicodeWidthChar::width(character).unwrap_or(0);
            if used.saturating_add(character_width) > budget {
                break;
            }
            used += character_width;
            characters.push(character);
        }
        characters.reverse();
        for character in characters {
            output.push(character);
        }
    }
    output.push('_');
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_app() -> App {
        let key_material = crate::vault::VaultKey {
            key: Zeroizing::new([0_u8; crate::crypto::KEY_LEN]),
            salt: [0_u8; crate::crypto::SALT_LEN],
            kdf: crate::crypto::KdfParams::default(),
        };
        App::new(VaultGuard {
            vault: crate::vault::Vault::default(),
            key_material,
            path: std::path::PathBuf::from("test-vault"),
            is_legacy: false,
            fingerprint: None,
        })
    }

    #[test]
    fn hub_list_and_detail_keep_passwords_hidden_by_default() {
        let mut app = test_app();
        app.session.vault.credentials.push(Credential {
            service: "github".to_string(),
            username: "alice".to_string(),
            password: "SecretPass-123!".to_string(),
        });

        let hub = app.render_frame(80, 24);
        assert!(hub.contains("Password Manager"), "{hub}");
        assert!(hub.contains("Authenticator"), "{hub}");
        assert!(!hub.contains("vault: unlocked"), "{hub}");
        assert!(!hub.contains("github"), "{hub}");

        app.handle_key(Key::Enter);
        assert_eq!(app.view, View::List);
        let list = app.render_frame(80, 24);
        assert!(list.contains("github (alice)"), "{list}");
        assert!(!list.contains("SecretPass-123!"), "{list}");
        assert!(!list.contains("Username:"), "{list}");

        app.handle_key(Key::Enter);
        assert_eq!(app.view, View::Detail);
        let hidden = app.render_frame(80, 24);
        assert!(hidden.contains("******** (hidden)"), "{hidden}");
        assert!(!hidden.contains("SecretPass-123!"), "{hidden}");

        app.handle_key(Key::Char('r'));
        let revealed = app.render_frame(80, 24);
        assert!(
            revealed.contains("Password revealed. Press r to hide."),
            "{revealed}"
        );
        assert!(revealed.contains("SecretPass-123!"), "{revealed}");

        app.handle_key(Key::Char('r'));
        let hidden_again = app.render_frame(80, 24);
        assert!(hidden_again.contains("******** (hidden)"), "{hidden_again}");
        assert!(!hidden_again.contains("SecretPass-123!"), "{hidden_again}");

        app.handle_key(Key::Char('r'));
        app.handle_key(Key::Esc);
        assert_eq!(app.view, View::List);
        let after_back = app.render_frame(80, 24);
        assert!(after_back.contains("github (alice)"), "{after_back}");
        assert!(!after_back.contains("SecretPass-123!"), "{after_back}");
    }

    #[test]
    fn pending_input_buffers_split_utf8_csi_and_standalone_escape() {
        let start = Instant::now();
        let mut pending = PendingInput::new();
        pending.push(&[0xc3]).unwrap();
        assert!(pending.drain_keys(start).is_empty());
        pending.push(&[0xa9]).unwrap();
        assert_eq!(pending.drain_keys(start), vec![Key::Char('é')]);

        pending.push(b"\x1b[").unwrap();
        assert!(pending.drain_keys(start).is_empty());
        pending.push(b"A").unwrap();
        assert_eq!(pending.drain_keys(start), vec![Key::Up]);

        pending.push(b"\x1b").unwrap();
        assert!(pending.drain_keys(start).is_empty());
        assert_eq!(pending.drain_keys(start + ESCAPE_TIMEOUT), vec![Key::Esc]);
        assert!(pending.bytes.is_empty());
    }

    #[test]
    fn pending_input_rejects_oversized_buffers() {
        let mut pending = PendingInput::new();
        let oversized = vec![b'a'; MAX_PENDING_INPUT + 1];
        assert!(pending.push(&oversized).is_err());
        pending.push(&vec![b'a'; MAX_PENDING_INPUT]).unwrap();
        assert!(pending.push(b"b").is_err());
    }

    #[test]
    fn terminal_and_canvas_dimensions_are_clamped() {
        assert_eq!(clamp_terminal_size(0, 0), (1, 1));
        assert_eq!(
            clamp_terminal_size(usize::MAX, usize::MAX),
            (MAX_TERMINAL_COLS, MAX_TERMINAL_ROWS)
        );
        let forged = libc::winsize {
            ws_row: u16::MAX,
            ws_col: u16::MAX,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        assert_eq!(
            terminal_size_from_winsize(forged),
            (MAX_TERMINAL_COLS, MAX_TERMINAL_ROWS)
        );
        let canvas = Canvas::new(usize::MAX, usize::MAX, ColorMode::Indexed);
        assert_eq!(canvas.width, MAX_TERMINAL_COLS);
        assert_eq!(canvas.height, MAX_TERMINAL_ROWS);
    }

    #[test]
    fn validation_failure_retains_modal_input_and_pending_state() {
        let mut app = test_app();
        app.open_add();
        app.modal =
            input_modal_with_buffer(InputFlow::CredentialService, Zeroizing::new("   ".into()));
        app.handle_key(Key::Enter);
        match &app.modal {
            Modal::Input { buffer, .. } => assert_eq!(buffer.as_str(), "   "),
            _ => panic!("expected input modal to remain"),
        }
        app.modal =
            input_modal_with_buffer(InputFlow::CredentialPassword, Zeroizing::new(String::new()));
        app.handle_key(Key::Enter);
        assert!(matches!(app.modal, Modal::Input { .. }));
    }

    #[test]
    fn parse_keys_decodes_navigation_and_control_keys() {
        let keys = parse_keys(b"\x1b[A\x1b[B\x1b[C\x1b[D\x1b[Z\t\r\x03\x7f\x15\x1bOA");
        assert_eq!(
            keys,
            vec![
                Key::Up,
                Key::Down,
                Key::Right,
                Key::Left,
                Key::BackTab,
                Key::Tab,
                Key::Enter,
                Key::CtrlC,
                Key::Backspace,
                Key::CtrlU,
                Key::Up,
            ]
        );
        assert_eq!(parse_keys("é".as_bytes()), vec![Key::Char('é')]);
        assert_eq!(parse_keys(b"\x1b"), vec![Key::Esc]);
    }

    #[test]
    fn canvas_sanitizes_controls_and_tracks_wide_cells() {
        let mut canvas = Canvas::new(6, 2, ColorMode::Indexed);
        canvas.put(0, 0, "a\nb\x1b中c", Style::Base, 6);
        assert_eq!(canvas.cells[0].ch, 'a');
        assert_eq!(canvas.cells[1].ch, ' ');
        assert_eq!(canvas.cells[2].ch, 'b');
        assert_eq!(canvas.cells[3].ch, ' ');
        assert_eq!(canvas.cells[4].ch, '中');
        assert_eq!(canvas.cells[4].width, 2);
        assert_eq!(canvas.cells[5].width, 0);
        assert!(canvas.render().starts_with("\x1b[H"));

        let mut panel = Canvas::new(4, 1, ColorMode::TrueColor);
        panel.fill_rect(0, 0, 4, 1, Style::Panel);
        panel.put(0, 0, "中", Style::Panel, 2);
        panel.put(0, 0, "x", Style::PanelSelected, 1);
        assert_eq!(panel.cells[0].ch, 'x');
        assert_eq!(panel.cells[0].style, Style::PanelSelected);
        assert_eq!(panel.cells[1].ch, ' ');
        assert_eq!(panel.cells[1].style, Style::PanelSelected);
    }

    #[test]
    fn display_input_masks_and_scrolls() {
        assert_eq!(display_input("", true, 5), "_");
        assert_eq!(display_input("abcd", true, 4), "***_");
        assert_eq!(display_input("abcdef", false, 4), "def_");
        assert_eq!(display_input("ab", false, 4), "ab_");
    }

    #[test]
    fn needle_matching_is_case_insensitive() {
        assert!(matches_needle("GitHub alice", "github"));
        assert!(matches_needle("GitHub", ""));
        assert!(!matches_needle("GitHub", "gitlab"));
    }

    fn canvas_rows(canvas: &Canvas) -> Vec<String> {
        (0..canvas.height)
            .map(|row| {
                let mut line = String::new();
                for column in 0..canvas.width {
                    let cell = canvas.cells[row * canvas.width + column];
                    if cell.width != 0 {
                        line.push(cell.ch);
                    }
                }
                line.trim_end().to_string()
            })
            .collect()
    }

    fn frame_rows(app: &App, width: usize, height: usize) -> Vec<String> {
        let mut canvas = Canvas::new(width, height, ColorMode::TrueColor);
        app.draw(&mut canvas);
        canvas_rows(&canvas)
    }

    fn is_logo_glyph(ch: char) -> bool {
        matches!(ch, '█' | '▀' | '▄')
    }

    fn rgb_distance(first: (u8, u8, u8), second: (u8, u8, u8)) -> f64 {
        let red = f64::from(first.0) - f64::from(second.0);
        let green = f64::from(first.1) - f64::from(second.1);
        let blue = f64::from(first.2) - f64::from(second.2);
        (red * red + green * green + blue * blue).sqrt()
    }

    fn assert_theme_frame(app: &App, width: usize, height: usize) {
        for mode in [ColorMode::TrueColor, ColorMode::Indexed] {
            let rendered = app.render_frame_with_mode(width, height, mode);
            let body = rendered
                .strip_prefix("\x1b[H")
                .expect("frame must start with cursor home");
            let rows: Vec<&str> = body.split("\r\n").collect();
            assert_eq!(rows.len(), height.clamp(1, MAX_TERMINAL_ROWS));
            for row in rows {
                assert!(row.starts_with("\x1b[0;"), "{row}");
                assert!(row.contains("\x1b[2K"), "{row}");
                assert!(row.ends_with("\x1b[0m"), "{row}");
                let initial_sgr = row.split('m').next().unwrap_or("");
                assert!(initial_sgr.contains(";38;"), "{row}");
                assert!(initial_sgr.contains(";48;"), "{row}");
                assert!(!row.contains("\x1b[7m"), "{row}");
                assert!(!row.contains("\x1b[2m"), "{row}");
                assert!(!row.contains(";39"), "{row}");
                assert!(!row.contains(";49"), "{row}");
            }
            match mode {
                ColorMode::TrueColor => assert!(!rendered.contains(";5;"), "{rendered}"),
                ColorMode::Indexed => {
                    let mut rest = rendered.as_str();
                    let mut found = 0;
                    while let Some(position) = rest.find(";5;") {
                        rest = &rest[position + 3..];
                        let digits: String = rest
                            .chars()
                            .take_while(|character| character.is_ascii_digit())
                            .collect();
                        let index: u16 = digits.parse().expect("indexed color index");
                        assert!((16..=255).contains(&index), "invalid indexed color {index}");
                        found += 1;
                        rest = &rest[digits.len()..];
                    }
                    assert!(found > 0);
                }
            }
        }
    }

    fn relative_luminance((red, green, blue): (u8, u8, u8)) -> f64 {
        fn channel(value: u8) -> f64 {
            let value = f64::from(value) / 255.0;
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue)
    }

    fn contrast_ratio(first: (u8, u8, u8), second: (u8, u8, u8)) -> f64 {
        let first = relative_luminance(first);
        let second = relative_luminance(second);
        let (high, low) = if first >= second {
            (first, second)
        } else {
            (second, first)
        };
        (high + 0.05) / (low + 0.05)
    }

    fn ansi_rgb(index: u8) -> (u8, u8, u8) {
        assert!(index >= 16, "host palette color {index} must not be used");
        if index <= 231 {
            let levels = [0_u8, 95, 135, 175, 215, 255];
            let offset = usize::from(index - 16);
            (
                levels[offset / 36],
                levels[(offset % 36) / 6],
                levels[offset % 6],
            )
        } else {
            let level = 8 + (index - 232) * 10;
            (level, level, level)
        }
    }

    fn resolved_rgb(color: Color) -> (u8, u8, u8) {
        match color {
            Color::Rgb(red, green, blue) => (red, green, blue),
            Color::Indexed(index) => ansi_rgb(index),
        }
    }

    #[test]
    fn color_mode_detection_uses_truecolor_when_advertised_and_falls_back() {
        assert_eq!(
            ColorMode::from_colorterm(Some("truecolor")),
            ColorMode::TrueColor
        );
        assert_eq!(
            ColorMode::from_colorterm(Some(" 24BIT ")),
            ColorMode::TrueColor
        );
        assert_eq!(ColorMode::from_colorterm(None), ColorMode::Indexed);
        assert_eq!(
            ColorMode::from_colorterm(Some("256color")),
            ColorMode::Indexed
        );
    }

    #[test]
    fn theme_renders_explicit_rgb_and_indexed_styles() {
        let app = test_app();
        let truecolor = app.render_frame_with_mode(80, 24, ColorMode::TrueColor);
        let indexed = app.render_frame_with_mode(80, 24, ColorMode::Indexed);
        assert!(truecolor.contains("38;2;"));
        assert!(truecolor.contains("48;2;"));
        assert!(!truecolor.contains("38;5;"));
        assert!(indexed.contains("38;5;"));
        assert!(indexed.contains("48;5;"));
        assert!(!indexed.contains("38;2;"));
        assert!(!truecolor.contains("[2m"));
        assert!(!truecolor.contains("[7m"));
        assert!(!indexed.contains("[2m"));
        assert!(!indexed.contains("[7m"));
        assert!(truecolor.ends_with("\x1b[0m"));
        assert!(indexed.ends_with("\x1b[0m"));
    }

    #[test]
    fn theme_palette_contrast_is_verified_in_both_color_modes() {
        let styles = [
            Style::Base,
            Style::Muted,
            Style::Strong,
            Style::Accent,
            Style::Logo,
            Style::Danger,
            Style::Success,
            Style::Header,
            Style::HeaderRule,
            Style::Footer,
            Style::Panel,
            Style::PanelMuted,
            Style::PanelStrong,
            Style::PanelAccent,
            Style::PanelBorder,
            Style::PanelSelected,
            Style::PanelSelectedStrong,
            Style::PanelSelectedAccent,
        ];
        let palette_colors = [
            THEME.background,
            THEME.surface,
            THEME.surface_selected,
            THEME.text,
            THEME.muted,
            THEME.title,
            THEME.accent,
            THEME.accent_strong,
            THEME.border,
            THEME.border_focus,
            THEME.success,
            THEME.danger,
        ];
        for color in palette_colors {
            assert!(
                color.indexed >= 16,
                "indexed fallback must avoid host colors 0-15"
            );
            let distance = rgb_distance(color.rgb, ansi_rgb(color.indexed));
            assert!(
                distance <= 20.0,
                "indexed fallback {distance:.1} is too far from {:?}",
                color.rgb
            );
        }
        for style in styles {
            let threshold = if matches!(style, Style::HeaderRule) {
                3.0
            } else {
                4.5
            };
            let (foreground, background) = style.colors();
            for mode in [ColorMode::TrueColor, ColorMode::Indexed] {
                let ratio = contrast_ratio(
                    resolved_rgb(foreground.resolve(mode)),
                    resolved_rgb(background.resolve(mode)),
                );
                assert!(
                    ratio >= threshold,
                    "{style:?} contrast {ratio:.2} below {threshold:.1} in {mode:?}"
                );
                let mut sgr = String::new();
                style.write_sgr(mode, &mut sgr);
                assert!(sgr.contains(";38;"), "{style:?} missing foreground: {sgr}");
                assert!(sgr.contains(";48;"), "{style:?} missing background: {sgr}");
            }
        }
    }

    #[test]
    fn theme_is_cool_slate_neutral_in_both_color_modes() {
        for color in [
            THEME.background,
            THEME.surface,
            THEME.surface_selected,
            THEME.text,
            THEME.muted,
            THEME.title,
            THEME.accent,
            THEME.accent_strong,
            THEME.border,
            THEME.border_focus,
            THEME.success,
            THEME.danger,
        ] {
            let (red, green, blue) = color.rgb;
            let high = red.max(green).max(blue);
            let low = red.min(green).min(blue);
            assert!(
                high - low <= 20,
                "token {color:?} is too saturated for slate neutrality"
            );
            assert!(
                red <= green && green <= blue,
                "token {color:?} must use a subtle cool slate undertone"
            );
            let (red, green, blue) = ansi_rgb(color.indexed);
            let high = red.max(green).max(blue);
            let low = red.min(green).min(blue);
            assert!(
                high - low <= 20,
                "indexed fallback {color:?} must stay neutral"
            );
        }
        assert_eq!(THEME.background.rgb, (13, 17, 23));
        assert_eq!(THEME.surface.rgb, (22, 27, 34));
        assert_eq!(THEME.text.rgb, (201, 209, 217));
        assert_eq!(THEME.muted.rgb, (139, 148, 158));
    }

    #[test]
    fn theme_is_applied_across_all_screens() {
        let mut app = test_app();
        app.session.vault.credentials.push(Credential {
            service: "github".to_string(),
            username: "alice".to_string(),
            password: "SecretPass-123!".to_string(),
        });
        app.session.vault.totps.push(TotpEntry {
            service: "gitlab".to_string(),
            digits: 6,
            period: 30,
            algorithm: totp::Algorithm::Sha1,
            issuer: Some("gitlab".to_string()),
            account: Some("alice".to_string()),
            secret: totp::decode_base32("JBSWY3DPEHPK3PXP").expect("valid TOTP secret"),
        });
        app.set_status("Ready", StatusKind::Info);
        assert_theme_frame(&app, 80, 24);
        assert_theme_frame(&app, 40, 10);

        app.open_section(Section::Passwords);
        assert_theme_frame(&app, 80, 24);
        app.filter = Zeroizing::new("git".to_string());
        app.filter_editing = true;
        assert_theme_frame(&app, 80, 24);
        app.filter.clear();
        app.filter_editing = false;
        app.open_detail();
        assert_theme_frame(&app, 80, 24);
        app.handle_key(Key::Char('r'));
        assert_theme_frame(&app, 80, 24);

        app.open_add();
        assert_theme_frame(&app, 80, 24);
        app.pending_credential = Some(PendingCredential {
            service: Zeroizing::new("github".to_string()),
            username: Zeroizing::new("alice".to_string()),
        });
        app.modal = Modal::PasswordChoice;
        assert_theme_frame(&app, 80, 24);
        app.modal = Modal::ConfirmDelete {
            kind: Section::Passwords,
            service: "github".to_string(),
        };
        app.set_status("Delete failed", StatusKind::Error);
        assert_theme_frame(&app, 80, 24);
        app.modal = Modal::None;

        app.set_status("Saved", StatusKind::Success);
        app.open_section(Section::Authenticator);
        assert_theme_frame(&app, 80, 24);
        app.open_detail();
        assert_theme_frame(&app, 80, 24);
    }

    #[test]
    fn hub_logo_is_large_centered_monochrome_wordmark_with_fallback() {
        let app = test_app();
        assert_eq!(HUB_LOGO_WIDTH, 34);
        assert_eq!(HUB_LOGO_ROWS.len(), 5);
        assert!(HUB_LOGO_ROWS
            .iter()
            .all(|row| UnicodeWidthStr::width(*row) == HUB_LOGO_WIDTH));
        let mut canvas = Canvas::new(80, 24, ColorMode::TrueColor);
        app.draw(&mut canvas);
        let mut min_col = usize::MAX;
        let mut max_col = 0;
        let mut logo_rows = Vec::new();
        for row in 0..canvas.height {
            let mut row_has_logo = false;
            for col in 0..canvas.width {
                let cell = canvas.cells[row * canvas.width + col];
                if is_logo_glyph(cell.ch) {
                    assert_eq!(cell.style, Style::Logo);
                    assert_eq!(cell.style.colors(), (THEME.text, THEME.background));
                    row_has_logo = true;
                    min_col = min_col.min(col);
                    max_col = max_col.max(col);
                }
            }
            if row_has_logo {
                logo_rows.push(row);
            }
        }
        assert_eq!(logo_rows.len(), HUB_LOGO_ROWS.len());
        assert_eq!(min_col, (80 - HUB_LOGO_WIDTH) / 2);
        assert_eq!(max_col, min_col + HUB_LOGO_WIDTH - 1);
        assert!(logo_rows[0] >= HUB_LOGO_MIN_PADDING * 2);
        for row in &logo_rows {
            for col in min_col..=max_col {
                assert_eq!(canvas.cells[row * canvas.width + col].style, Style::Logo);
            }
        }
        let rows = canvas_rows(&canvas);
        let card_row = rows
            .iter()
            .position(|row| row.contains("Password Manager"))
            .expect("password card");
        assert!(card_row >= logo_rows.last().copied().unwrap_or(0) + 1 + HUB_LOGO_CARD_GAP);
        for mode in [ColorMode::TrueColor, ColorMode::Indexed] {
            let rendered = app.render_frame_with_mode(80, 24, mode);
            let mut sgr = String::new();
            Style::Logo.write_sgr(mode, &mut sgr);
            assert!(rendered.contains(&sgr), "{rendered}");
        }

        let compact = frame_rows(&app, 40, 10);
        assert!(compact.first().is_some_and(|row| row.contains("possy")));
        assert!(compact.iter().all(|row| !row.chars().any(is_logo_glyph)));
        let short = frame_rows(&app, 80, 14);
        assert!(short.iter().any(|row| row.contains("possy")));
        assert!(short.iter().all(|row| !row.chars().any(is_logo_glyph)));
        let threshold = frame_rows(&app, 80, 15);
        assert!(threshold.iter().any(|row| row.chars().any(is_logo_glyph)));
        let mut narrow = Canvas::new(HUB_LOGO_MIN_WIDTH - 1, 24, ColorMode::TrueColor);
        app.draw_hub(&mut narrow);
        let narrow_rows = canvas_rows(&narrow);
        assert!(narrow_rows.iter().any(|row| row.contains("possy")));
        assert!(narrow_rows
            .iter()
            .all(|row| !row.chars().any(is_logo_glyph)));
        let mut wide_enough = Canvas::new(HUB_LOGO_MIN_WIDTH, 24, ColorMode::TrueColor);
        app.draw_hub(&mut wide_enough);
        assert!(canvas_rows(&wide_enough)
            .iter()
            .any(|row| row.chars().any(is_logo_glyph)));
    }

    #[test]
    fn hub_cards_omit_numeric_prefixes_counts_and_empty_state_lines() {
        let mut app = test_app();
        for (width, height) in [(40, 10), (55, 24), (80, 24)] {
            let rows = frame_rows(&app, width, height);
            for row in &rows {
                assert!(!row.contains("[1]"), "{row}");
                assert!(!row.contains("[2]"), "{row}");
                assert!(!row.contains("empty"), "{row}");
                assert!(!row.contains("credential"), "{row}");
                assert!(!row.contains("entries"), "{row}");
                assert!(!row.contains("entry"), "{row}");
            }
            let password_row = rows
                .iter()
                .find(|row| row.contains("Password Manager"))
                .expect("password card");
            assert!(
                password_row.contains("▸ Password Manager"),
                "{password_row}"
            );
        }
        app.session.vault.credentials.push(Credential {
            service: "github".to_string(),
            username: "alice".to_string(),
            password: "SecretPass-123!".to_string(),
        });
        app.session.vault.totps.push(TotpEntry {
            service: "gitlab".to_string(),
            digits: 6,
            period: 30,
            algorithm: totp::Algorithm::Sha1,
            issuer: None,
            account: None,
            secret: vec![1, 2, 3],
        });
        let rows = frame_rows(&app, 80, 24);
        for row in &rows {
            assert!(!row.contains("github"), "{row}");
            assert!(!row.contains("gitlab"), "{row}");
            assert!(!row.contains("alice"), "{row}");
            assert!(!row.contains("SecretPass-123!"), "{row}");
            assert!(!row.contains("1 credential"), "{row}");
            assert!(!row.contains("1 TOTP"), "{row}");
        }
    }

    #[test]
    fn hub_cards_are_side_by_side_when_wide_and_stack_responsively() {
        let app = test_app();
        let mut canvas = Canvas::new(80, 24, ColorMode::TrueColor);
        app.draw(&mut canvas);
        let markers: Vec<&Cell> = canvas.cells.iter().filter(|cell| cell.ch == '▸').collect();
        assert_eq!(markers.len(), 1);
        assert_eq!(markers[0].style, Style::PanelSelectedAccent);
        let bars: Vec<&Cell> = canvas.cells.iter().filter(|cell| cell.ch == '┃').collect();
        assert_eq!(bars.len(), HUB_CARD_HEIGHT);
        assert!(bars
            .iter()
            .all(|cell| cell.style == Style::PanelSelectedAccent));
        let top_edges: Vec<&Cell> = canvas.cells.iter().filter(|cell| cell.ch == '▔').collect();
        let bottom_edges: Vec<&Cell> = canvas.cells.iter().filter(|cell| cell.ch == '▁').collect();
        assert!(top_edges
            .iter()
            .any(|cell| cell.style == Style::PanelSelectedBorder));
        assert!(top_edges
            .iter()
            .any(|cell| cell.style == Style::PanelQuietBorder));
        assert!(bottom_edges
            .iter()
            .any(|cell| cell.style == Style::PanelSelectedBorder));
        assert!(bottom_edges
            .iter()
            .any(|cell| cell.style == Style::PanelQuietBorder));
        assert!(!canvas
            .cells
            .iter()
            .any(|cell| matches!(cell.ch, '╭' | '╮' | '╰' | '╯' | '│' | '─')));
        let wide = frame_rows(&app, 80, 24);
        let wide_card_row = wide
            .iter()
            .find(|row| row.contains("Password Manager"))
            .expect("password card row");
        assert!(wide_card_row.contains("Authenticator"), "{wide_card_row}");
        assert!(
            wide_card_row.contains("▸ Password Manager"),
            "{wide_card_row}"
        );
        assert!(
            !wide_card_row.contains("▸ Authenticator"),
            "{wide_card_row}"
        );

        let boundary = frame_rows(&app, 56, 24);
        assert!(boundary
            .iter()
            .any(|row| { row.contains("Password Manager") && row.contains("Authenticator") }));

        let stacked = frame_rows(&app, 55, 24);
        assert!(stacked.iter().any(|row| row.chars().any(is_logo_glyph)));
        let password_row = stacked
            .iter()
            .find(|row| row.contains("Password Manager"))
            .expect("stacked password card");
        assert!(!password_row.contains("Authenticator"), "{password_row}");
        let auth_row = stacked
            .iter()
            .find(|row| row.contains("Authenticator"))
            .expect("stacked authenticator card");
        assert!(!auth_row.contains("Password Manager"), "{auth_row}");

        let compact = frame_rows(&app, 40, 10);
        assert!(compact.first().is_some_and(|row| row.contains("possy")));
        let compact_password = compact
            .iter()
            .find(|row| row.contains("Password Manager"))
            .expect("compact password card");
        assert!(!compact_password.contains("Authenticator"));
        let compact_auth = compact
            .iter()
            .find(|row| row.contains("Authenticator"))
            .expect("compact authenticator card");
        assert!(!compact_auth.contains("Password Manager"));
    }

    #[test]
    fn hub_navigation_and_hotkeys_follow_card_focus() {
        let mut app = test_app();
        assert_eq!(app.view, View::Hub);
        assert_eq!(app.section, Section::Passwords);

        app.handle_key(Key::Right);
        assert_eq!(app.section, Section::Authenticator);
        app.handle_key(Key::Left);
        assert_eq!(app.section, Section::Passwords);
        app.handle_key(Key::Char('l'));
        assert_eq!(app.section, Section::Authenticator);
        app.handle_key(Key::Char('h'));
        assert_eq!(app.section, Section::Passwords);
        app.handle_key(Key::Char('j'));
        assert_eq!(app.section, Section::Authenticator);
        app.handle_key(Key::Char('k'));
        assert_eq!(app.section, Section::Passwords);
        app.handle_key(Key::Tab);
        assert_eq!(app.section, Section::Authenticator);
        app.handle_key(Key::BackTab);
        assert_eq!(app.section, Section::Passwords);

        app.handle_key(Key::Char('2'));
        assert_eq!(app.view, View::List);
        assert_eq!(app.section, Section::Authenticator);
        app.handle_key(Key::Esc);
        assert_eq!(app.view, View::Hub);

        app.handle_key(Key::Char('1'));
        assert_eq!(app.view, View::List);
        assert_eq!(app.section, Section::Passwords);
        app.handle_key(Key::Esc);

        app.handle_key(Key::Char('a'));
        assert_eq!(app.view, View::List);
        assert_eq!(app.section, Section::Authenticator);
        app.handle_key(Key::Esc);

        app.handle_key(Key::Char('p'));
        assert_eq!(app.view, View::List);
        assert_eq!(app.section, Section::Passwords);
        app.handle_key(Key::Esc);

        app.handle_key(Key::Right);
        let focused = frame_rows(&app, 80, 24);
        let focused_row = focused
            .iter()
            .find(|row| row.contains("Authenticator"))
            .expect("authenticator card");
        assert!(focused_row.contains("▸ Authenticator"), "{focused_row}");
        assert!(!focused_row.contains("▸ Password Manager"), "{focused_row}");
        app.handle_key(Key::Enter);
        assert_eq!(app.view, View::List);
        assert_eq!(app.section, Section::Authenticator);
    }
}
