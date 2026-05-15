//! Help overlay and small confirmation popups.

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

const BINDINGS: &[(&str, &str)] = &[
    ("?",        "toggle this help"),
    ("/",        "focus search (Esc to leave search)"),
    ("j / ↓",    "next entry"),
    ("k / ↑",    "previous entry"),
    ("g / G",    "top / bottom of list"),
    ("Enter",    "open entry detail"),
    ("a",        "add new entry"),
    ("e",        "edit selected entry"),
    ("d, then y","delete selected entry (y/n to confirm)"),
    ("s",        "push encrypted vault to VPS"),
    ("p",        "pull encrypted vault from VPS"),
    ("Tab",      "(edit) next field"),
    ("Ctrl-S",   "(edit) save"),
    ("Esc",      "(edit/detail) discard / back"),
    ("Ctrl-C",   "quit immediately"),
    ("q",        "quit (from list)"),
];

pub fn draw(f: &mut Frame) {
    let area = centered(70, 70, f.area());
    f.render_widget(Clear, area);

    let mut lines: Vec<Line> = Vec::with_capacity(BINDINGS.len() + 2);
    lines.push(Line::from(Span::styled(
        "Keybindings",
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(""));
    for (k, v) in BINDINGS {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{:<10}", k),
                Style::default().fg(Color::Yellow),
            ),
            Span::raw("  "),
            Span::raw(*v),
        ]));
    }
    let p = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .alignment(Alignment::Left)
        .block(Block::default().borders(Borders::ALL).title(" Help (q/Esc to close) "));
    f.render_widget(p, area);
}

pub fn draw_confirm(f: &mut Frame, prompt: &str) {
    let area = centered(50, 20, f.area());
    f.render_widget(Clear, area);
    let p = Paragraph::new(Line::from(prompt))
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).title(" Confirm "));
    f.render_widget(p, area);
}

fn centered(pct_w: u16, pct_h: u16, r: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - pct_h) / 2),
            Constraint::Percentage(pct_h),
            Constraint::Percentage((100 - pct_h) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - pct_w) / 2),
            Constraint::Percentage(pct_w),
            Constraint::Percentage((100 - pct_w) / 2),
        ])
        .split(v[1])[1]
}
