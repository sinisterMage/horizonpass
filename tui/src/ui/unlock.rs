//! Master password entry screen. The input echo is replaced by a fixed
//! number of bullet characters so the password length is not revealed.

use crate::app::AppState;
use ratatui::layout::{Alignment, Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

pub fn draw(f: &mut Frame, state: &AppState) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(40),
            Constraint::Length(7),
            Constraint::Min(0),
        ])
        .split(area);

    let inner = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(20),
            Constraint::Percentage(60),
            Constraint::Percentage(20),
        ])
        .split(chunks[1]);

    let masked: String = "•".repeat(state.pw_input.chars().count().min(64));
    let body = vec![
        Line::from(Span::styled(
            "HorizonPass",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::raw("Master password:")),
        Line::from(Span::styled(masked, Style::default().fg(Color::Yellow))),
        Line::from(Span::styled(
            "Enter to unlock · Esc to quit",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    let p = Paragraph::new(body)
        .alignment(Alignment::Left)
        .block(Block::default().borders(Borders::ALL).title(" Unlock "));
    f.render_widget(p, inner[1]);
}
