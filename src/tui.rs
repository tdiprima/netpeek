use crate::connection::{self, Connection, ConnectionState};
use crate::process::{self, ProcessInfo};

use chrono::{DateTime, Local};
use crossterm::ExecutableCommand;
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};

use std::collections::HashMap;
use std::io::stdout;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq)]
enum View {
    All,
    Listening,
    Established,
    ProcessDetail,
}

struct App {
    connections: Vec<Connection>,
    inode_map: HashMap<u64, ProcessInfo>,
    table_state: TableState,
    view: View,
    previous_view: View,
    detail_connection: Option<Connection>,
    search_query: String,
    searching: bool,
    hostname: String,
    should_quit: bool,
    last_refresh: DateTime<Local>,
    refresh_error: Option<String>,
}

impl App {
    fn new(connections: Vec<Connection>) -> Self {
        let hostname = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let mut app = App {
            connections,
            inode_map: process::map_inodes_to_processes(),
            table_state: TableState::default(),
            view: View::All,
            previous_view: View::All,
            detail_connection: None,
            search_query: String::new(),
            searching: false,
            hostname,
            should_quit: false,
            last_refresh: Local::now(),
            refresh_error: None,
        };
        if !app.filtered_connections().is_empty() {
            app.table_state.select(Some(0));
        }
        app
    }

    fn refresh(&mut self) {
        self.apply_refresh(connection::gather_all());
    }

    fn apply_refresh(&mut self, result: anyhow::Result<Vec<Connection>>) {
        match result {
            Ok(connections) => {
                self.connections = connections;
                self.inode_map = process::map_inodes_to_processes();
                self.last_refresh = Local::now();
                self.refresh_error = None;
            }
            Err(e) => self.refresh_error = Some(format!("{e:#}")),
        }
    }

    fn filtered_connections(&self) -> Vec<&Connection> {
        self.connections
            .iter()
            .filter(|c| match self.view {
                View::Listening => c.is_listening(),
                View::Established => c.is_established(),
                View::All | View::ProcessDetail => true,
            })
            .filter(|c| {
                if self.search_query.is_empty() {
                    return true;
                }
                let query = self.search_query.to_lowercase();
                let process_name = self
                    .inode_map
                    .get(&c.inode)
                    .map(|p| p.name.to_lowercase())
                    .unwrap_or_default();
                let local = format!("{}:{}", c.local_address, c.local_port).to_lowercase();
                let remote = c
                    .remote_address
                    .map(|a| format!("{}:{}", a, c.remote_port.unwrap_or(0)))
                    .unwrap_or_default()
                    .to_lowercase();

                process_name.contains(&query)
                    || local.contains(&query)
                    || remote.contains(&query)
                    || c.protocol.to_string().to_lowercase().contains(&query)
                    || c.state.to_string().to_lowercase().contains(&query)
            })
            .collect()
    }

    fn selected_connection(&self) -> Option<&Connection> {
        let filtered = self.filtered_connections();
        self.table_state
            .selected()
            .and_then(|i| filtered.get(i).copied())
    }

    fn stats(&self) -> (usize, usize, usize, usize) {
        let total = self.connections.len();
        let listening = self.connections.iter().filter(|c| c.is_listening()).count();
        let established = self
            .connections
            .iter()
            .filter(|c| c.is_established())
            .count();
        let other = total - listening - established;
        (total, listening, established, other)
    }
}

pub fn run() -> anyhow::Result<()> {
    enable_raw_mode()?;
    stdout().execute(EnterAlternateScreen)?;

    let result = run_app();

    disable_raw_mode()?;
    stdout().execute(LeaveAlternateScreen)?;

    result
}

fn run_app() -> anyhow::Result<()> {
    let backend = CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;
    let mut app = App::new(connection::gather_all()?);
    let mut last_refresh = Instant::now();

    loop {
        terminal.draw(|frame| draw(frame, &mut app))?;

        if event::poll(Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
        {
            handle_input(&mut app, key.code, key.modifiers);
        }

        if app.should_quit {
            break;
        }

        if last_refresh.elapsed() >= Duration::from_secs(2) {
            app.refresh();
            last_refresh = Instant::now();
        }
    }

    Ok(())
}

fn handle_input(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
    if app.searching {
        match code {
            KeyCode::Esc => {
                app.searching = false;
                app.search_query.clear();
            }
            KeyCode::Enter => {
                app.searching = false;
            }
            KeyCode::Backspace => {
                app.search_query.pop();
            }
            KeyCode::Char(c) => {
                app.search_query.push(c);
            }
            _ => {}
        }
        return;
    }

    if app.view == View::ProcessDetail {
        match code {
            KeyCode::Esc | KeyCode::Backspace => {
                app.view = app.previous_view;
                app.detail_connection = None;
            }
            KeyCode::Char('q') => app.should_quit = true,
            _ => {}
        }
        return;
    }

    match code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => {
            app.should_quit = true;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            let selected = app.table_state.selected().unwrap_or(0);
            if selected > 0 {
                app.table_state.select(Some(selected - 1));
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            let filtered_len = app.filtered_connections().len();
            let selected = app.table_state.selected().unwrap_or(0);
            if selected + 1 < filtered_len {
                app.table_state.select(Some(selected + 1));
            }
        }
        KeyCode::Enter => {
            if let Some(conn) = app.selected_connection() {
                app.detail_connection = Some(conn.clone());
                app.previous_view = app.view;
                app.view = View::ProcessDetail;
            }
        }
        KeyCode::Char('/') => {
            app.searching = true;
            app.search_query.clear();
        }
        KeyCode::Char('l') => {
            app.view = if app.view == View::Listening {
                View::All
            } else {
                View::Listening
            };
            app.table_state.select(Some(0));
        }
        KeyCode::Char('e') => {
            app.view = if app.view == View::Established {
                View::All
            } else {
                View::Established
            };
            app.table_state.select(Some(0));
        }
        KeyCode::Char('r') => {
            app.refresh();
        }
        _ => {}
    }
}

fn draw(frame: &mut ratatui::Frame, app: &mut App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(if app.refresh_error.is_some() { 5 } else { 3 }),
            Constraint::Min(5),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(frame.area());

    draw_header(frame, chunks[0], app);

    if app.view == View::ProcessDetail {
        draw_process_detail(frame, chunks[1], app);
    } else {
        draw_table(frame, chunks[1], app);
    }

    draw_stats(frame, chunks[2], app);
    draw_footer(frame, chunks[3], app);
}

fn draw_header(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let view_label = match app.view {
        View::All => "All Connections",
        View::Listening => "Listening Only",
        View::Established => "Established Only",
        View::ProcessDetail => "Process Detail",
    };

    let title = format!(" NetPeek  host: {} ", app.hostname);
    let mut lines = vec![Line::from(vec![
        Span::styled(
            title,
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            format!("[{}]", view_label),
            Style::default().fg(Color::Yellow),
        ),
    ])];
    if let Some(error) = &app.refresh_error {
        let red = Style::default().fg(Color::Red);
        lines.push(Line::styled(
            format!(
                " REFRESH FAILED: showing old data. Last success: {}",
                app.last_refresh.format("%Y-%m-%d %H:%M:%S")
            ),
            red,
        ));
        lines.push(Line::styled(format!(" {error}"), red));
    }
    let header = Paragraph::new(lines).block(Block::default().borders(Borders::ALL));

    frame.render_widget(header, area);
}

fn draw_table(frame: &mut ratatui::Frame, area: Rect, app: &mut App) {
    let filtered = app.filtered_connections();

    let header = Row::new(vec![
        Cell::from("Proto"),
        Cell::from("Local"),
        Cell::from("Remote"),
        Cell::from("State"),
        Cell::from("Process"),
        Cell::from("User"),
    ])
    .style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = filtered
        .iter()
        .map(|conn| {
            let process_info = app.inode_map.get(&conn.inode);
            let process_name = process_info.map(|p| p.name.as_str()).unwrap_or("-");
            let user = process_info.map(|p| p.user.as_str()).unwrap_or("-");

            let remote = match (&conn.remote_address, conn.remote_port) {
                (Some(addr), Some(port)) => format!("{}:{}", addr, port),
                _ => "*".to_string(),
            };

            let state_style = match conn.state {
                ConnectionState::Listen => Style::default().fg(Color::Green),
                ConnectionState::Established => Style::default().fg(Color::Cyan),
                ConnectionState::TimeWait | ConnectionState::CloseWait => {
                    Style::default().fg(Color::Yellow)
                }
                ConnectionState::Close | ConnectionState::Closing => {
                    Style::default().fg(Color::Red)
                }
                _ => Style::default(),
            };

            Row::new(vec![
                Cell::from(conn.protocol.to_string()),
                Cell::from(format!("{}:{}", conn.local_address, conn.local_port)),
                Cell::from(remote),
                Cell::from(Span::styled(conn.state.to_string(), state_style)),
                Cell::from(process_name.to_string()),
                Cell::from(user.to_string()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(22),
            Constraint::Length(22),
            Constraint::Length(14),
            Constraint::Length(18),
            Constraint::Min(10),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("> ");

    frame.render_stateful_widget(table, area, &mut app.table_state);
}

fn draw_process_detail(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let content = if let Some(conn) = &app.detail_connection {
        let process_info = app.inode_map.get(&conn.inode);
        let remote = match (&conn.remote_address, conn.remote_port) {
            (Some(addr), Some(port)) => format!("{}:{}", addr, port),
            _ => "*".to_string(),
        };

        if let Some(info) = process_info {
            format!(
                concat!(
                    "\n  PID:          {}\n",
                    "  Process:      {}\n",
                    "  User:         {}\n",
                    "  Command:\n",
                    "    {}\n",
                    "\n  Connection:\n",
                    "    {}:{} -> {}\n",
                    "\n  State:        {}\n",
                    "  Protocol:     {}",
                ),
                info.pid,
                info.name,
                info.user,
                info.command,
                conn.local_address,
                conn.local_port,
                remote,
                conn.state,
                conn.protocol,
            )
        } else {
            format!(
                concat!(
                    "\n  Connection:\n",
                    "    {}:{} -> {}\n",
                    "\n  State:     {}\n",
                    "  Protocol:  {}\n",
                    "\n  (Process information unavailable \u{2014} may need root)",
                ),
                conn.local_address, conn.local_port, remote, conn.state, conn.protocol,
            )
        }
    } else {
        "\n  No connection selected.".to_string()
    };

    let detail = Paragraph::new(content)
        .block(
            Block::default()
                .title(" Process Details ")
                .borders(Borders::ALL),
        )
        .wrap(Wrap { trim: false });

    frame.render_widget(detail, area);
}

fn draw_stats(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let (total, listening, established, other) = app.stats();

    let stats = Paragraph::new(Line::from(vec![
        Span::raw("  Connections: "),
        Span::styled(
            total.to_string(),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("     Listening: "),
        Span::styled(listening.to_string(), Style::default().fg(Color::Green)),
        Span::raw("     Established: "),
        Span::styled(established.to_string(), Style::default().fg(Color::Cyan)),
        Span::raw("     Other: "),
        Span::styled(other.to_string(), Style::default().fg(Color::Yellow)),
    ]))
    .block(Block::default().borders(Borders::ALL));

    frame.render_widget(stats, area);
}

fn draw_footer(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let content = if app.searching {
        Line::from(vec![
            Span::styled(" Search: ", Style::default().fg(Color::Yellow)),
            Span::raw(&app.search_query),
            Span::styled("_", Style::default().add_modifier(Modifier::SLOW_BLINK)),
        ])
    } else {
        Line::from(vec![
            Span::styled(" [L]", Style::default().fg(Color::Yellow)),
            Span::raw(" Listen  "),
            Span::styled("[E]", Style::default().fg(Color::Yellow)),
            Span::raw(" Established  "),
            Span::styled("[/]", Style::default().fg(Color::Yellow)),
            Span::raw(" Search  "),
            Span::styled("[R]", Style::default().fg(Color::Yellow)),
            Span::raw(" Refresh  "),
            Span::styled("[Enter]", Style::default().fg(Color::Yellow)),
            Span::raw(" Details  "),
            Span::styled("[Q]", Style::default().fg(Color::Yellow)),
            Span::raw(" Quit"),
        ])
    };

    frame.render_widget(Paragraph::new(content), area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn render(app: &mut App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        terminal.backend().to_string()
    }

    #[test]
    fn failed_refresh_shows_error_and_last_success_until_recovery() {
        let mut app = App::new(Vec::new());
        assert!(!render(&mut app).contains("REFRESH FAILED"));

        let last_success = app.last_refresh.format("%Y-%m-%d %H:%M:%S").to_string();
        app.apply_refresh(Err(anyhow::anyhow!("cannot read /proc/net/tcp")));
        let screen = render(&mut app);
        assert!(screen.contains("REFRESH FAILED"));
        assert!(screen.contains(&last_success));
        assert!(screen.contains("cannot read /proc/net/tcp"));

        app.apply_refresh(Ok(Vec::new()));
        assert!(!render(&mut app).contains("REFRESH FAILED"));
    }
}
