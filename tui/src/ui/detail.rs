//! Read-only single-entry view.

use crate::app::{filter_indices, AppState};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

pub fn draw(f: &mut Frame, state: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(0), Constraint::Length(1)])
        .split(f.area());

    let filtered = filter_indices(&state.plain.entries, &state.list_filter);
    let Some(&idx) = filtered.get(state.list_selected) else {
        return;
    };
    let e = &state.plain.entries[idx];

    let masked_pw: String = "•".repeat(e.password.chars().count().min(32));
    let lines = vec![
        labeled("Title", &e.title),
        labeled("Username", &e.username),
        labeled("Password", &masked_pw),
        labeled("URL", &e.url),
        Line::from(""),
        Line::from(Span::styled(
            "Notes",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(e.notes.as_str()),
    ];

    let p = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(" Entry "));
    f.render_widget(p, chunks[0]);

    let hint = Paragraph::new(Line::from(Span::styled(
        "e edit · Esc back",
        Style::default().fg(Color::DarkGray),
    )));
    f.render_widget(hint, chunks[1]);
}

fn labeled<'a>(label: &'a str, value: &'a str) -> Line<'a> {
    Line::from(vec![
        Span::styled(
            format!("{label}: "),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::raw(value),
    ])
}
