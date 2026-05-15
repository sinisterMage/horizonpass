//! Top-level Ratatui rendering. `render` dispatches to per-screen draw
//! functions and stamps the status bar + active overlay on top.

use crate::app::{AppState, Overlay, Screen};
use ratatui::Frame;

mod detail;
mod edit;
mod help;
mod list;
mod status;
mod unlock;

pub fn render(f: &mut Frame, state: &AppState) {
    match state.screen {
        Screen::Unlock => unlock::draw(f, state),
        Screen::List => list::draw(f, state),
        Screen::Detail => detail::draw(f, state),
        Screen::Edit => edit::draw(f, state),
    }
    status::draw(f, state);
    match state.overlay {
        Overlay::Help => help::draw(f),
        Overlay::DeleteConfirm => help::draw_confirm(f, "Delete this entry? [y/n]"),
        Overlay::SyncStatus => help::draw_confirm(f, "Syncing… (Esc to dismiss)"),
        Overlay::None => {}
    }
}
