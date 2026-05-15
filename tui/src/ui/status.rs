//! Bottom status bar shown on every screen.

use crate::app::AppState;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

pub fn draw(f: &mut Frame, state: &AppState) {
    let area = f.area();
    // Reserve the bottom row of the entire frame.
    let h = area.height;
    if h < 2 {
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(0), Constraint::Length(1)])
        .split(area);

    let sync_label = match state.last_sync {
        Some(t) => format!("synced {}s ago", t.elapsed().as_secs()),
        None => "never synced".into(),
    };

    let p = Paragraph::new(Line::from(vec![
        Span::styled(" HorizonPass ", Style::default().fg(Color::Cyan)),
        Span::raw("│ "),
        Span::raw(state.status.clone()),
        Span::raw("  │  "),
        Span::styled(sync_label, Style::default().fg(Color::DarkGray)),
    ]));
    f.render_widget(p, chunks[1]);
}
