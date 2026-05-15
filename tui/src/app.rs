//! TUI app state machine and event loop.
//!
//! Screens:
//!   Unlock   — master password entry
//!   List     — searchable entry list (default after unlock)
//!   Detail   — read-only view of a single entry
//!   Edit     — add or modify
//!   Help     — keybinding overlay (toggle with `?`)
//!
//! Keybindings are documented in `src/ui/help.rs` and surfaced via the
//! help overlay.

use crate::config::Config;
use crate::crypto::{MasterKey, SessionToken};
use crate::storage;
use crate::ui;
use crate::vault::{Entry, KdfParams, Plaintext};
use anyhow::{anyhow, Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io::{stdout, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// One of the five visible screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Unlock,
    List,
    Detail,
    Edit,
}

/// Active modal overlay, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overlay {
    None,
    Help,
    DeleteConfirm,
    SyncStatus,
}

/// In-memory app state. Held only while the TUI is running; never
/// serialized. `key`, `plain`, and `pw_input` carry secrets.
pub struct AppState {
    pub vault_path: PathBuf,
    pub config: Config,

    pub screen: Screen,
    pub overlay: Overlay,
    pub status: String,
    pub last_sync: Option<Instant>,

    pub pw_input: String,
    pub key: Option<MasterKey>,
    pub kdf: KdfParams,
    pub salt: Vec<u8>,
    pub plain: Plaintext,
    pub dirty: bool,

    pub list_filter: String,
    pub list_selected: usize,
    pub editing: Option<Entry>,
    pub edit_field: EditField,
    pub focus_search: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditField {
    Title,
    Username,
    Password,
    Url,
    Notes,
}

impl EditField {
    pub fn next(self) -> Self {
        match self {
            EditField::Title => EditField::Username,
            EditField::Username => EditField::Password,
            EditField::Password => EditField::Url,
            EditField::Url => EditField::Notes,
            EditField::Notes => EditField::Title,
        }
    }
}

/// Run the interactive TUI. Returns once the user quits.
pub fn run(cfg: &Config, vault_path: &Path) -> Result<()> {
    if !vault_path.exists() {
        return Err(anyhow!(
            "no vault at {} — run `horizonpass init` first",
            vault_path.display()
        ));
    }

    let vf = storage::read_file(vault_path)?;
    let mut state = AppState {
        vault_path: vault_path.to_path_buf(),
        config: cfg.clone(),
        screen: Screen::Unlock,
        overlay: Overlay::None,
        status: format!("Locked. Engine: {}", crate::ffi::engine_version()),
        last_sync: None,
        pw_input: String::new(),
        key: None,
        kdf: vf.kdf,
        salt: vf.decode_salt()?,
        plain: Plaintext::default(),
        dirty: false,
        list_filter: String::new(),
        list_selected: 0,
        editing: None,
        edit_field: EditField::Title,
        focus_search: false,
    };

    let mut term = setup_terminal()?;
    let result = event_loop(&mut term, &mut state, &vf);
    teardown_terminal(&mut term)?;
    result
}

fn setup_terminal() -> Result<Terminal<CrosstermBackend<std::io::Stdout>>> {
    enable_raw_mode().context("enable raw mode")?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen).context("enter alt screen")?;
    let backend = CrosstermBackend::new(out);
    Terminal::new(backend).context("create terminal")
}

fn teardown_terminal(
    term: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
) -> Result<()> {
    disable_raw_mode().ok();
    execute!(term.backend_mut(), LeaveAlternateScreen).ok();
    term.show_cursor().ok();
    Ok(())
}

fn event_loop(
    term: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    state: &mut AppState,
    vf: &crate::vault::VaultFile,
) -> Result<()> {
    loop {
        term.draw(|f| ui::render(f, state))?;
        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        let ev = event::read()?;
        let Event::Key(k) = ev else { continue };
        if k.kind == KeyEventKind::Release {
            continue;
        }

        // Global: Ctrl-C quits no matter the screen.
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            break;
        }
        // Global help toggle.
        if state.screen != Screen::Edit && state.screen != Screen::Unlock {
            if k.code == KeyCode::Char('?') {
                state.overlay = match state.overlay {
                    Overlay::Help => Overlay::None,
                    _ => Overlay::Help,
                };
                continue;
            }
            if state.overlay != Overlay::None {
                if matches!(k.code, KeyCode::Esc | KeyCode::Char('q')) {
                    state.overlay = Overlay::None;
                }
                continue;
            }
        }

        match state.screen {
            Screen::Unlock => handle_unlock(state, k, vf)?,
            Screen::List => handle_list(state, k)?,
            Screen::Detail => handle_detail(state, k),
            Screen::Edit => handle_edit(state, k)?,
        }
    }
    Ok(())
}

fn handle_unlock(
    state: &mut AppState,
    k: crossterm::event::KeyEvent,
    vf: &crate::vault::VaultFile,
) -> Result<()> {
    match k.code {
        KeyCode::Enter => {
            let key = MasterKey::derive(state.pw_input.as_bytes(), &state.salt, &state.kdf)?;
            match storage::decrypt(vf, &key) {
                Ok(p) => {
                    state.plain = p;
                    state.key = Some(key);
                    state.screen = Screen::List;
                    state.pw_input.zeroize_secret();
                    state.status = format!("Unlocked. {} entries.", state.plain.entries.len());
                }
                Err(e) => {
                    state.pw_input.zeroize_secret();
                    state.status = format!("Unlock failed: {e}");
                }
            }
        }
        KeyCode::Esc => {
            return Err(anyhow!("user cancelled at unlock"));
        }
        KeyCode::Backspace => {
            state.pw_input.pop();
        }
        KeyCode::Char(c) => {
            state.pw_input.push(c);
        }
        _ => {}
    }
    Ok(())
}

fn handle_list(state: &mut AppState, k: crossterm::event::KeyEvent) -> Result<()> {
    if state.focus_search {
        match k.code {
            KeyCode::Esc | KeyCode::Enter => state.focus_search = false,
            KeyCode::Backspace => {
                state.list_filter.pop();
                state.list_selected = 0;
            }
            KeyCode::Char(c) => {
                state.list_filter.push(c);
                state.list_selected = 0;
            }
            _ => {}
        }
        return Ok(());
    }
    let filtered = filter_indices(&state.plain.entries, &state.list_filter);
    match k.code {
        KeyCode::Char('q') => return Err(anyhow!("user quit")),
        KeyCode::Char('/') => state.focus_search = true,
        KeyCode::Char('j') | KeyCode::Down => {
            if !filtered.is_empty() && state.list_selected + 1 < filtered.len() {
                state.list_selected += 1;
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.list_selected = state.list_selected.saturating_sub(1);
        }
        KeyCode::Char('g') => state.list_selected = 0,
        KeyCode::Char('G') => {
            if !filtered.is_empty() {
                state.list_selected = filtered.len() - 1;
            }
        }
        KeyCode::Enter => {
            if !filtered.is_empty() {
                state.screen = Screen::Detail;
            }
        }
        KeyCode::Char('a') => {
            state.editing = Some(Entry::new("New entry".into()));
            state.edit_field = EditField::Title;
            state.screen = Screen::Edit;
        }
        KeyCode::Char('e') => {
            if let Some(&idx) = filtered.get(state.list_selected) {
                state.editing = Some(state.plain.entries[idx].clone());
                state.edit_field = EditField::Title;
                state.screen = Screen::Edit;
            }
        }
        KeyCode::Char('d') => {
            if !filtered.is_empty() {
                state.overlay = Overlay::DeleteConfirm;
            }
        }
        KeyCode::Char('y') if state.overlay == Overlay::DeleteConfirm => {
            if let Some(&idx) = filtered.get(state.list_selected) {
                state.plain.entries.remove(idx);
                state.plain.revision += 1;
                state.dirty = true;
                save_now(state)?;
                state.status = "Entry deleted.".into();
            }
            state.overlay = Overlay::None;
        }
        KeyCode::Char('n') if state.overlay == Overlay::DeleteConfirm => {
            state.overlay = Overlay::None;
        }
        KeyCode::Char('s') => {
            state.overlay = Overlay::SyncStatus;
            match crate::sync::push(&state.config, &state.vault_path) {
                Ok(()) => {
                    state.last_sync = Some(Instant::now());
                    state.status = "Push OK.".into();
                }
                Err(e) => state.status = format!("Push failed: {e}"),
            }
        }
        KeyCode::Char('p') => {
            match crate::sync::pull(&state.config, &state.vault_path) {
                Ok(()) => {
                    state.last_sync = Some(Instant::now());
                    state.status =
                        "Pull OK — restart to re-decrypt with current key.".into();
                }
                Err(e) => state.status = format!("Pull failed: {e}"),
            }
        }
        _ => {}
    }
    Ok(())
}

fn handle_detail(state: &mut AppState, k: crossterm::event::KeyEvent) {
    match k.code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => {
            state.screen = Screen::List;
        }
        KeyCode::Char('e') => {
            let filtered = filter_indices(&state.plain.entries, &state.list_filter);
            if let Some(&idx) = filtered.get(state.list_selected) {
                state.editing = Some(state.plain.entries[idx].clone());
                state.edit_field = EditField::Title;
                state.screen = Screen::Edit;
            }
        }
        _ => {}
    }
}

fn handle_edit(
    state: &mut AppState,
    k: crossterm::event::KeyEvent,
) -> Result<()> {
    let Some(entry) = state.editing.as_mut() else { return Ok(()); };

    // Ctrl-S saves; Esc discards.
    if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('s') {
        commit_edit(state)?;
        return Ok(());
    }
    match k.code {
        KeyCode::Esc => {
            state.editing = None;
            state.screen = Screen::List;
        }
        KeyCode::Tab => state.edit_field = state.edit_field.next(),
        KeyCode::Backspace => match state.edit_field {
            EditField::Title => {
                entry.title.pop();
            }
            EditField::Username => {
                entry.username.pop();
            }
            EditField::Password => {
                entry.password.pop();
            }
            EditField::Url => {
                entry.url.pop();
            }
            EditField::Notes => {
                entry.notes.pop();
            }
        },
        KeyCode::Char(c) => match state.edit_field {
            EditField::Title => entry.title.push(c),
            EditField::Username => entry.username.push(c),
            EditField::Password => entry.password.push(c),
            EditField::Url => entry.url.push(c),
            EditField::Notes => entry.notes.push(c),
        },
        _ => {}
    }
    Ok(())
}

fn commit_edit(state: &mut AppState) -> Result<()> {
    let Some(mut entry) = state.editing.take() else { return Ok(()); };
    entry.updated_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Some(existing) = state.plain.entries.iter_mut().find(|e| e.id == entry.id) {
        *existing = entry;
    } else {
        state.plain.entries.push(entry);
    }
    state.plain.revision += 1;
    state.dirty = true;
    save_now(state)?;
    state.screen = Screen::List;
    state.status = "Saved.".into();
    Ok(())
}

fn save_now(state: &mut AppState) -> Result<()> {
    let Some(key) = state.key.as_ref() else {
        return Err(anyhow!("no key — vault is locked"));
    };
    storage::write_vault(&state.vault_path, &state.kdf, &state.salt, key, &state.plain)?;
    state.dirty = false;
    Ok(())
}

/// Indices into `entries` that match the current filter.
pub fn filter_indices(entries: &[Entry], filter: &str) -> Vec<usize> {
    if filter.is_empty() {
        return (0..entries.len()).collect();
    }
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.matches(filter))
        .map(|(i, _)| i)
        .collect()
}

/// Read the master password from stdin, derive the key, decrypt the vault,
/// generate a session token, and emit a minimal JSON line for the browser
/// extension's native messaging host to consume.
pub fn issue_session_token(vault_path: &Path) -> Result<()> {
    let stdin = std::io::stdin();
    let mut pw = String::new();
    stdin.lock().read_line(&mut pw)?;
    let pw = pw.trim_end_matches('\n').trim_end_matches('\r').to_string();

    let vf = storage::read_file(vault_path)?;
    let salt = vf.decode_salt()?;
    let key = MasterKey::derive(pw.as_bytes(), &salt, &vf.kdf)?;
    // Confirm the key actually unlocks by attempting decrypt.
    let _plain = storage::decrypt(&vf, &key)?;
    let tok = SessionToken::new()?;
    let mut out = std::io::stdout();
    writeln!(
        out,
        "{}",
        serde_json::json!({
            "session_token": tok.as_str(),
            "expires_in": 300,
            "engine_version": crate::ffi::engine_version(),
        })
    )?;
    Ok(())
}

// Add a small extension to String so the unlock screen can wipe on submit.
trait WipeStr {
    fn zeroize_secret(&mut self);
}
impl WipeStr for String {
    fn zeroize_secret(&mut self) {
        use zeroize::Zeroize;
        unsafe { self.as_bytes_mut().zeroize() }
        self.clear();
    }
}
