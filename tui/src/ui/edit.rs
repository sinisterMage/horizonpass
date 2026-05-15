//! Add/edit entry form.

use crate::app::{AppState, EditField};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

pub fn draw(f: &mut Frame, state: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(f.area());

    let Some(e) = state.editing.as_ref() else { return };
    let masked: String = "•".repeat(e.password.chars().count());

    field(f, chunks[0], "Title", &e.title, state.edit_field == EditField::Title);
    field(f, chunks[1], "Username", &e.username, state.edit_field == EditField::Username);
    field(f, chunks[2], "Password", &masked, state.edit_field == EditField::Password);
    field(f, chunks[3], "URL", &e.url, state.edit_field == EditField::Url);
    field(f, chunks[4], "Notes", &e.notes, state.edit_field == EditField::Notes);

    let hint = Paragraph::new(Line::from(Span::styled(
        "Tab next · Ctrl-S save · Esc cancel",
        Style::default().fg(Color::DarkGray),
    )));
    f.render_widget(hint, chunks[5]);
}

fn field(f: &mut Frame, area: ratatui::layout::Rect, label: &str, value: &str, active: bool) {
    let style = if active {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .title(Span::styled(format!(" {label} "), style));
    let p = Paragraph::new(value).block(block);
    f.render_widget(p, area);
}
