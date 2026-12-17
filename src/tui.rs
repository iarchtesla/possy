// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 possy contributors

use crate::clipboard::copy_to_clipboard;
use crate::interactive::{generate_secure_password, prompt_master_password};
use crate::totp::{self, TotpEntry};
use crate::vault::{Credential, VaultGuard};
use anyhow::{anyhow, Result};
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::Once;
use std::time::{Duration, Instant};
use unicode_width::UnicodeWidthChar;
use zeroize::Zeroizing;

const ENTER_SCREEN: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H";
const LEAVE_SCREEN: &[u8] = b"\x1b[0m\x1b[?25h\x1b[?1049l";
const MIN_WIDTH: usize = 40;
const MIN_HEIGHT: usize = 10;
const STATUS_TTL: Duration = Duration::from_secs(4);
const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const INPUT_LIMIT: usize = 4096;
const FILTER_LIMIT: usize = 128;
const FIELD_LABEL_WIDTH: usize = 10;

static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);
static SAVED_TERMIOS: AtomicPtr<libc::termios> = AtomicPtr::new(std::ptr::null_mut());
static PANIC_HOOK: Once = Once::new();

extern "C" fn terminate_signal(signal: libc::c_int) {
    emergency_restore();
    unsafe {
        // SAFETY: `_exit` is async-signal-safe and terminates without running destructors.
        libc::_exit(128 + signal);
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
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                break;
            }
        } else {
            break;
        }
    }
}

fn emergency_restore() {
    if !TERMINAL_ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    let pointer = SAVED_TERMIOS.load(Ordering::Acquire);
    if !pointer.is_null() {
        unsafe {
            // SAFETY: `pointer` refers to the leaked original termios saved on entry.
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, pointer);
        }
    }
    raw_write_stderr(LEAVE_SCREEN);
}

struct TerminalGuard {
    _private: (),
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        let original = read_termios()?;
        let raw = build_raw_mode(&original);
        set_termios(&raw)?;
        SAVED_TERMIOS.store(Box::into_raw(Box::new(original)), Ordering::Release);
        TERMINAL_ACTIVE.store(true, Ordering::SeqCst);
        let setup = (|| -> Result<()> {
            install_signal_handlers()?;
            PANIC_HOOK.call_once(|| {
                let previous = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |info| {
                    emergency_restore();
                    previous(info);
                }));
            });
            write_stderr(ENTER_SCREEN)?;
            Ok(())
        })();
        if let Err(error) = setup {
            emergency_restore();
            return Err(error);
        }
        Ok(Self { _private: () })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        emergency_restore();
    }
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
    raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
    raw.c_iflag &= !(libc::IXON | libc::ICRNL | libc::BRKINT | libc::INPCK | libc::ISTRIP);
    raw.c_oflag &= !libc::OPOST;
    raw.c_cflag |= libc::CS8;
    raw.c_cc[libc::VMIN] = 0;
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

fn install_signal_handlers() -> Result<()> {
    for signal in [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGTSTP,
    ] {
        let result = unsafe {
            // SAFETY: the handler and mask are initialized before `sigaction`.
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = terminate_signal as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut action.sa_mask);
            action.sa_flags = 0;
            libc::sigaction(signal, &action, std::ptr::null_mut())
        };
        if result != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}

fn write_stderr(bytes: &[u8]) -> Result<()> {
    let mut stderr = io::stderr().lock();
    stderr.write_all(bytes)?;
    stderr.flush()?;
    Ok(())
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
    if result == 0 && size.ws_col > 0 && size.ws_row > 0 {
        return (usize::from(size.ws_col), usize::from(size.ws_row));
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

fn parse_keys(bytes: &[u8]) -> Vec<Key> {
    let mut keys = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let Some(&byte) = bytes.get(index) else {
            break;
        };
        match byte {
            0x1b => {
                if bytes.get(index + 1) == Some(&b'[') {
                    let start = index + 2;
                    let mut end = start;
                    while let Some(&value) = bytes.get(end) {
                        if (0x40..=0x7e).contains(&value) {
                            break;
                        }
                        end += 1;
                    }
                    if let Some(&final_byte) = bytes.get(end) {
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
                    keys.push(Key::Esc);
                    index += 1;
                    continue;
                }
                if bytes.get(index + 1) == Some(&b'O') {
                    if let Some(&final_byte) = bytes.get(index + 2) {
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
    keys
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Normal,
    Bold,
    Dim,
    Accent,
    Selected,
    Header,
    Danger,
    Success,
    TabInactive,
}

impl Style {
    const fn code(self) -> &'static str {
        match self {
            Style::Normal => "\x1b[0m",
            Style::Bold => "\x1b[1m",
            Style::Dim => "\x1b[2m",
            Style::Accent => "\x1b[36m",
            Style::Selected => "\x1b[7m",
            Style::Header => "\x1b[1;97;44m",
            Style::Danger => "\x1b[31m",
            Style::Success => "\x1b[32m",
            Style::TabInactive => "\x1b[2;37m",
        }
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
}

impl Canvas {
    fn new(width: usize, height: usize) -> Self {
        Self {
            width,
            height,
            cells: vec![Cell::blank(Style::Normal); width.saturating_mul(height)],
        }
    }

    fn clear_overlap(&mut self, x: usize, y: usize) {
        if x >= self.width || y >= self.height {
            return;
        }
        let index = y * self.width + x;
        let width = self.cells[index].width;
        if width == 2 {
            self.cells[index] = Cell::blank(Style::Normal);
            if x + 1 < self.width {
                self.cells[index + 1] = Cell::blank(Style::Normal);
            }
        } else if width == 0 {
            if x > 0 {
                let previous = index.saturating_sub(1);
                if self.cells[previous].width == 2 {
                    self.cells[previous] = Cell::blank(Style::Normal);
                }
            }
            self.cells[index] = Cell::blank(Style::Normal);
        }
    }

    fn blank_cell(&mut self, x: usize, y: usize, style: Style) {
        if x >= self.width || y >= self.height {
            return;
        }
        self.clear_overlap(x, y);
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
            self.clear_overlap(column, y);
            if width == 2 {
                self.clear_overlap(column + 1, y);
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
            output.push_str("\x1b[2K");
            let mut current = Style::Normal;
            output.push_str(current.code());
            let mut column = 0;
            while column < self.width {
                let cell = self.cells[row * self.width + column];
                if cell.width == 0 {
                    column += 1;
                    continue;
                }
                if cell.style != current {
                    current = cell.style;
                    output.push_str(current.code());
                }
                output.push(cell.ch);
                let step = if cell.width == 2 { 2 } else { 1 };
                column += step;
            }
            if current != Style::Normal {
                output.push_str(Style::Normal.code());
            }
            if row + 1 < self.height {
                output.push_str("\r\n");
            }
        }
        output
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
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
        eprintln!("Vault locked.");
    }
    result
}

fn input_modal(flow: InputFlow) -> Modal {
    let (title, prompt, secret) = match flow {
        InputFlow::CredentialService => ("Add credential", "Service name", false),
        InputFlow::CredentialUsername => ("Add credential", "Username", false),
        InputFlow::CredentialPassword => ("Add credential", "Password", true),
        InputFlow::TotpService => ("Add TOTP", "Service name", false),
        InputFlow::TotpSecret => ("Add TOTP", "Secret (Base32) or otpauth URI", true),
    };
    Modal::Input {
        flow,
        title: title.to_string(),
        prompt: prompt.to_string(),
        buffer: Zeroizing::new(String::new()),
        secret,
    }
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
        loop {
            let now_second = totp::current_timestamp().ok();
            if now_second != last_second {
                last_second = now_second;
                dirty = true;
            }
            if self.clear_expired_status() {
                dirty = true;
            }
            if last_refresh.elapsed() >= REFRESH_INTERVAL {
                self.refresh_from_disk();
                last_refresh = Instant::now();
                dirty = true;
            }
            if dirty {
                let (width, height) = terminal_size();
                let frame = self.render_frame(width, height);
                write_stderr(frame.as_bytes())?;
                dirty = false;
            }
            if let Some(bytes) = poll_stdin(150)? {
                for key in parse_keys(&bytes) {
                    if !self.handle_key(key) {
                        return Ok(());
                    }
                    dirty = true;
                }
            }
        }
    }

    fn refresh_from_disk(&mut self) {
        let selected_before = if self.view == View::Detail {
            self.selected_service()
        } else {
            None
        };
        let refresh_error = self.session.refresh().err();
        if self.view == View::Detail
            && (selected_before.is_none() || selected_before != self.selected_service())
        {
            self.view = View::List;
            self.reveal = false;
            self.set_status("Selected entry is no longer available.", StatusKind::Error);
        }
        if let Some(error) = refresh_error {
            self.set_status(format!("Vault refresh failed: {error}"), StatusKind::Error);
        }
        self.ensure_selection();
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
            Key::Up
            | Key::Down
            | Key::Left
            | Key::Right
            | Key::Tab
            | Key::BackTab
            | Key::Char('k')
            | Key::Char('j') => self.toggle_hub_selection(),
            Key::Enter => self.open_section(self.section),
            Key::Char('1') => self.open_section(Section::Passwords),
            Key::Char('2') => self.open_section(Section::Authenticator),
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
                    let Some(pending) = self.pending_credential.take() else {
                        self.set_status("Nothing to add.", StatusKind::Error);
                        return;
                    };
                    let service = pending.service.to_string();
                    let username = pending.username.to_string();
                    match generate_secure_password() {
                        Ok(password) => {
                            self.save_credential(service, username, password.as_str(), true)
                        }
                        Err(error) => {
                            self.set_status(
                                format!("Password generation failed: {error}"),
                                StatusKind::Error,
                            );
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
                    self.modal = input_modal(flow);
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
                    self.modal = input_modal(flow);
                    return;
                }
                let Some(pending) = self.pending_credential.take() else {
                    self.set_status("Credential entry state lost.", StatusKind::Error);
                    return;
                };
                let service = pending.service.to_string();
                let username = pending.username.to_string();
                self.save_credential(service, username, buffer.as_str(), false);
            }
            InputFlow::TotpService => {
                let service = buffer.trim().to_string();
                if service.is_empty() {
                    self.set_status("Service name must not be empty.", StatusKind::Error);
                    self.modal = input_modal(flow);
                    return;
                }
                self.pending_totp_service = Some(Zeroizing::new(service));
                self.modal = input_modal(InputFlow::TotpSecret);
            }
            InputFlow::TotpSecret => {
                let Some(service) = self.pending_totp_service.take() else {
                    self.set_status("TOTP entry state lost.", StatusKind::Error);
                    return;
                };
                let result = (|| -> Result<()> {
                    let config = totp::parse_secret_or_uri(buffer.as_str())?;
                    config.validate()?;
                    let entry = TotpEntry {
                        service: service.to_string(),
                        digits: config.digits,
                        period: config.period,
                        algorithm: config.algorithm,
                        issuer: config.issuer.clone(),
                        account: config.account.clone(),
                        secret: config.secret.clone(),
                    };
                    drop(config);
                    let service_name = service.to_string();
                    self.session.mutate(|vault| {
                        if vault
                            .totps
                            .iter()
                            .any(|existing| existing.service == service_name)
                        {
                            return Err(anyhow!(
                                "TOTP already configured for service '{service_name}'"
                            ));
                        }
                        vault.totps.push(entry);
                        Ok(())
                    })
                })();
                match result {
                    Ok(()) => {
                        self.section = Section::Authenticator;
                        self.filter.clear();
                        self.filter_editing = false;
                        self.reveal = false;
                        self.select_service(service.as_str());
                        self.view = View::Detail;
                        self.set_status(
                            format!("TOTP added for '{}'.", service.as_str()),
                            StatusKind::Success,
                        );
                    }
                    Err(error) => {
                        self.set_status(format!("Failed to add TOTP: {error}"), StatusKind::Error);
                    }
                }
            }
        }
    }

    fn save_credential(
        &mut self,
        service: String,
        username: String,
        password: &str,
        generated: bool,
    ) {
        let credential = Credential {
            service: service.clone(),
            username,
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
                self.select_service(&service);
                self.view = View::Detail;
                let message = if generated {
                    format!("Generated password saved for '{service}' (press c to copy).")
                } else {
                    format!("Credential saved for '{service}'.")
                };
                self.set_status(message, StatusKind::Success);
            }
            Err(error) => self.set_status(format!("Save failed: {error}"), StatusKind::Error),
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
                let password = Zeroizing::new(credential.password.clone());
                copy_to_clipboard(password.as_str())?;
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
                let config = entry.config();
                let now = totp::current_timestamp()?;
                let code = Zeroizing::new(totp::totp_at(&config, now)?);
                let remaining = totp::remaining_seconds(config.period, now)?;
                drop(config);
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
        let mut canvas = Canvas::new(width.max(1), height.max(1));
        self.draw(&mut canvas);
        canvas.render()
    }

    fn draw(&self, canvas: &mut Canvas) {
        let width = canvas.width;
        let height = canvas.height;
        if width < MIN_WIDTH || height < MIN_HEIGHT {
            canvas.fill_rect(0, 0, width, height, Style::Normal);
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
        canvas.fill_rect(0, 0, width, height, Style::Normal);
        if self.view == View::Hub {
            self.draw_hub(canvas);
        } else {
            self.draw_workspace(canvas);
        }
        self.draw_modal(canvas);
    }

    fn draw_hub(&self, canvas: &mut Canvas) {
        let width = canvas.width;
        let center_y = canvas.height / 2;
        put_centered(
            canvas,
            center_y.saturating_sub(3),
            "possy",
            Style::Bold,
            width,
        );
        for (offset, section) in [Section::Passwords, Section::Authenticator]
            .into_iter()
            .enumerate()
        {
            let selected = self.section == section;
            let label = if selected {
                format!("> {} <", section.label())
            } else {
                format!("  {}  ", section.label())
            };
            let style = if selected {
                Style::Selected
            } else {
                Style::Normal
            };
            put_centered(
                canvas,
                center_y.saturating_sub(1).saturating_add(offset),
                &label,
                style,
                width,
            );
        }
        let hint_row = center_y
            .saturating_add(3)
            .min(canvas.height.saturating_sub(1));
        put_centered(
            canvas,
            hint_row,
            "Up/Down choose  Enter open  q quit",
            Style::Dim,
            width,
        );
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
        let separator = "-".repeat(width);
        canvas.put(0, 1, &separator, Style::Dim, width);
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
        canvas.fill_rect(0, status_row, width, 1, Style::Normal);
        if let Some(status) = &self.status {
            canvas.put(
                1,
                status_row,
                &status.text,
                status.kind.style(),
                width.saturating_sub(2),
            );
        }
        let footer_row = height.saturating_sub(1);
        canvas.fill_rect(0, footer_row, width, 1, Style::TabInactive);
        canvas.put(
            1,
            footer_row,
            self.footer_hints(),
            Style::TabInactive,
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
            (View::Hub, _) => "Up/Down choose | Enter open | q lock & quit",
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
        canvas.put(x, y, &title, Style::Bold, width);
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
            canvas.put(x + 1, row, message, Style::Dim, width.saturating_sub(1));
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
                canvas.fill_rect(x, row_y, width, 1, Style::Selected);
            }
            let prefix = if selected { "> " } else { "  " };
            let prefix_style = if selected {
                Style::Selected
            } else {
                Style::Dim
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
                Style::Selected
            } else {
                Style::Bold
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
        canvas.put(x, y, " Credential ", Style::Bold, width);
        let end = y.saturating_add(height);
        let Some(index) = self.selected_actual_index() else {
            let message = if self.session.vault.credentials.is_empty() {
                "No credentials stored. Press 'a' to add."
            } else {
                "No credential matches the filter."
            };
            if y.saturating_add(1) < end {
                canvas.put(x + 1, y + 1, message, Style::Dim, width.saturating_sub(1));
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
                Style::Normal,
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
                Style::Normal,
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
                    Style::Dim,
                );
            }
            row = row.saturating_add(1);
        }
        if self.reveal && row < end {
            canvas.put(
                x + 1,
                row,
                "Password revealed. Press r to hide.",
                Style::Dim,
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
                Style::Dim,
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
        canvas.put(x, y, " TOTP ", Style::Bold, width);
        let end = y.saturating_add(height);
        let Some(index) = self.selected_actual_index() else {
            let message = if self.session.vault.totps.is_empty() {
                "No TOTP entries stored. Press 'a' to add."
            } else {
                "No TOTP entry matches the filter."
            };
            if y.saturating_add(1) < end {
                canvas.put(x + 1, y + 1, message, Style::Dim, width.saturating_sub(1));
            }
            return;
        };
        let Some(entry) = self.session.vault.totps.get(index) else {
            return;
        };
        let config = entry.config();
        let output = (|| -> Result<(Zeroizing<String>, u64)> {
            let now = totp::current_timestamp()?;
            let code = Zeroizing::new(totp::totp_at(&config, now)?);
            let remaining = totp::remaining_seconds(config.period, now)?;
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
                Style::Normal,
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
                    draw_field(canvas, x, row, width, "Expires:", &expires, Style::Bold);
                    row = row.saturating_add(1);
                }
                if row < end {
                    let bar_width = width.saturating_sub(4).clamp(1, 30);
                    let bar_width_u64 = u64::try_from(bar_width).unwrap_or(1);
                    let filled =
                        usize::try_from(remaining.saturating_mul(bar_width_u64) / config.period)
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
            draw_field(canvas, x, row, width, "Issuer:", issuer, Style::Normal);
            row = row.saturating_add(1);
        }
        if row < end {
            let account = entry.account.as_deref().unwrap_or("-");
            draw_field(canvas, x, row, width, "Account:", account, Style::Normal);
            row = row.saturating_add(1);
        }
        if row < end {
            let algorithm = match entry.algorithm {
                totp::Algorithm::Sha1 => "SHA1",
                totp::Algorithm::Sha256 => "SHA256",
                totp::Algorithm::Sha512 => "SHA512",
            };
            draw_field(
                canvas,
                x,
                row,
                width,
                "Algorithm:",
                algorithm,
                Style::Normal,
            );
            row = row.saturating_add(1);
        }
        if row < end {
            let period = format!("{}s", entry.period);
            draw_field(canvas, x, row, width, "Period:", &period, Style::Normal);
            row = row.saturating_add(1);
        }
        if row < end {
            let digits = format!("{}", entry.digits);
            draw_field(canvas, x, row, width, "Digits:", &digits, Style::Normal);
            row = row.saturating_add(1);
        }
        row = row.saturating_add(1);
        if row < end {
            canvas.put(
                x + 1,
                row,
                "c copy code   d delete",
                Style::Dim,
                width.saturating_sub(1),
            );
        }
        drop(config);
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
                        (format!("{prompt}:"), Style::Normal),
                        (format!("> {visible}"), Style::Accent),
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
                        (format!("Set password for {account}:"), Style::Normal),
                        (
                            "[g] Generate a secure random password".to_string(),
                            Style::Accent,
                        ),
                        ("[m] Enter a password manually".to_string(), Style::Accent),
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
                        (format!("{action} '{service}'?"), Style::Normal),
                        ("This action cannot be undone.".to_string(), Style::Dim),
                    ],
                    "y confirm   n / Esc cancel",
                )
            }
        };
        let mut desired_width = title.chars().count().saturating_add(6);
        for (text, _) in &lines {
            desired_width = desired_width.max(text.chars().count().saturating_add(4));
        }
        desired_width = desired_width.max(hints.len().saturating_add(4)).max(36);
        let box_width = desired_width
            .min(canvas.width.saturating_sub(4))
            .max(20)
            .min(canvas.width);
        let box_height = lines.len().saturating_add(4).min(canvas.height);
        let box_x = canvas.width.saturating_sub(box_width) / 2;
        let box_y = canvas.height.saturating_sub(box_height) / 2;
        canvas.fill_rect(box_x, box_y, box_width, box_height, Style::Normal);
        let inner_width = box_width.saturating_sub(2);
        let horizontal = "-".repeat(inner_width);
        canvas.put(box_x, box_y, "+", Style::Accent, 1);
        canvas.put(box_x + 1, box_y, &horizontal, Style::Accent, inner_width);
        canvas.put(box_x + box_width - 1, box_y, "+", Style::Accent, 1);
        let bottom = box_y + box_height - 1;
        for offset in 1..box_height.saturating_sub(1) {
            let row = box_y + offset;
            canvas.put(box_x, row, "|", Style::Accent, 1);
            canvas.put(box_x + box_width - 1, row, "|", Style::Accent, 1);
        }
        canvas.put(box_x, bottom, "+", Style::Accent, 1);
        canvas.put(box_x + 1, bottom, &horizontal, Style::Accent, inner_width);
        canvas.put(box_x + box_width - 1, bottom, "+", Style::Accent, 1);
        let title_text = format!(" {title} ");
        canvas.put(
            box_x + 2,
            box_y,
            &title_text,
            Style::Bold,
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
            Style::Dim,
            box_width.saturating_sub(4),
        );
    }
}

fn put_centered(canvas: &mut Canvas, row: usize, text: &str, style: Style, width: usize) {
    let text_width: usize = text.chars().filter_map(UnicodeWidthChar::width).sum();
    let x = width.saturating_sub(text_width) / 2;
    canvas.put(x, row, text, style, width.saturating_sub(x));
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
    canvas.put(label_x, row, label, Style::Dim, label_width);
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
    let mut characters: Vec<char> = if secret {
        let count = buffer.chars().count().min(width.saturating_sub(1).max(1));
        vec!['*'; count]
    } else {
        buffer.chars().collect()
    };
    if characters.len() >= width {
        let keep = width.saturating_sub(1);
        let start = characters.len().saturating_sub(keep);
        characters.drain(..start);
    }
    let mut output = String::with_capacity(characters.len() + 1);
    for character in characters {
        output.push(character);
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
        let mut canvas = Canvas::new(6, 2);
        canvas.put(0, 0, "a\nb\x1b中c", Style::Normal, 6);
        assert_eq!(canvas.cells[0].ch, 'a');
        assert_eq!(canvas.cells[1].ch, ' ');
        assert_eq!(canvas.cells[2].ch, 'b');
        assert_eq!(canvas.cells[3].ch, ' ');
        assert_eq!(canvas.cells[4].ch, '中');
        assert_eq!(canvas.cells[4].width, 2);
        assert_eq!(canvas.cells[5].width, 0);
        assert!(canvas.render().starts_with("\x1b[H"));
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
}
