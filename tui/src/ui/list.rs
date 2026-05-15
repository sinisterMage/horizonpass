//! Vault list with live-filter search.

use crate::app::{filter_indices, AppState};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};
use ratatui::Frame;

pub fn draw(f: &mut Frame, state: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(f.area());

    let title_style = if state.focus_search {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    };
    let search = Paragraph::new(Line::from(vec![
        Span::raw("/ "),
        Span::styled(&state.list_filter, Style::default().fg(Color::Yellow)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(Span::styled(" Search ", title_style)),
    );
    f.render_widget(search, chunks[0]);

    let filtered = filter_indices(&state.plain.entries, &state.list_filter);
    let items: Vec<ListItem> = filtered
        .iter()
        .map(|&i| {
            let e = &state.plain.entries[i];
            let title = if e.title.is_empty() { "(untitled)" } else { e.title.as_str() };
            ListItem::new(Line::from(vec![
                Span::styled(title, Style::default().add_modifier(Modifier::BOLD)),
                Span::raw("  "),
                Span::styled(
                    e.username.as_str(),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::raw("  "),
                Span::styled(e.url.as_str(), Style::default().fg(Color::Blue)),
            ]))
        })
        .collect();

    let mut ls = ListState::default();
    if !items.is_empty() {
        ls.select(Some(state.list_selected.min(items.len() - 1)));
    }
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Vault ({} entries) ", state.plain.entries.len())),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    f.render_stateful_widget(list, chunks[1], &mut ls);

    let hint = Paragraph::new(Line::from(vec![Span::styled(
        "? help · / search · a add · e edit · d del · s push · p pull · q quit",
        Style::default().fg(Color::DarkGray),
    )]));
    f.render_widget(hint, chunks[2]);
}
