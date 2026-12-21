use std::io;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use heimianpilu_core::group::{group_decrypt, group_encrypt, group_init, group_rotate};
use heimianpilu_core::ratchet::{
    prekey_keygen, ratchet_decrypt, ratchet_encrypt, session_accept, session_init,
};
use heimianpilu_core::replay::replay_check;
use heimianpilu_core::transcript::{transcript_link, transcript_verify, TranscriptEntry};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

#[derive(Debug, Clone)]
pub struct ChannelEntry {
    pub name: String,
    pub peer: String,
    pub badge: String,
    pub dh_step: u64,
    pub send_count: u64,
    pub recv_count: u64,
    pub skipped_keys: usize,
    pub replay_status: String,
    pub transcript_valid: bool,
    pub transcript_checked: usize,
    pub messages: Vec<MessageLine>,
}

#[derive(Debug, Clone)]
pub struct MessageLine {
    pub sender: String,
    pub tag: String,
    pub body: String,
    pub digest_prefix: String,
}

#[derive(Debug, Clone)]
pub struct SpoonbillTuiState {
    pub active_pane: usize,
    pub selected_channel: usize,
    pub channels: Vec<ChannelEntry>,
}

impl SpoonbillTuiState {
    pub fn build_demo() -> Self {
        // 1. Live PQ Hybrid Double Ratchet: Taipei HQ <-> Tokyo Sales (with out-of-order delivery)
        let tokyo_pk = prekey_keygen("tokyo-sales", "pk-jp-2026").expect("prekey");
        let init = session_init("taipei-hq", &tokyo_pk.pk_bundle).expect("init");
        let acc = session_accept("tokyo-sales", &tokyo_pk.sk_bundle, &init.handshake_msg)
            .expect("accept");

        let mut tpe = init.state;
        let mut tyo = acc.state;

        let e0 = ratchet_encrypt(&tpe, "Q4 consolidation ledger ready for Tokyo audit", "tpe-tyo")
            .expect("e0");
        tpe = e0.state;
        let e1 = ratchet_encrypt(&tpe, "Attach FX CTA schedule (JPY/TWD 0.2145)", "tpe-tyo")
            .expect("e1");
        tpe = e1.state;

        // Deliver e1 first (out-of-order), then e0
        let d1 = ratchet_decrypt(&tyo, &e1.frame, "tpe-tyo").expect("d1");
        tyo = d1.state;
        let d0 = ratchet_decrypt(&tyo, &e0.frame, "tpe-tyo").expect("d0");
        tyo = d0.state;

        // Tokyo replies -> triggers DH ratchet step 2
        let e2 = ratchet_encrypt(&tyo, "Tokyo verified; signing wire mandate via daguanjiu", "tpe-tyo")
            .expect("e2");
        tyo = e2.state;
        let d2 = ratchet_decrypt(&tpe, &e2.frame, "tpe-tyo").expect("d2");
        tpe = d2.state;

        // Anti-replay check
        let r0 = replay_check(None, 0, 64).expect("r0");
        let r2 = replay_check(Some(&r0.state), 2, 64).expect("r2");
        let r1 = replay_check(Some(&r2.state), 1, 64).expect("r1");
        let r1_dup = replay_check(Some(&r1.state), 1, 64).expect("r1_dup");

        // Transcript chain
        let g0 = "0".repeat(64);
        let h1 = transcript_link(&g0, &e0.frame.frame_digest, "hmp-tx-v1");
        let h2 = transcript_link(&h1, &e1.frame.frame_digest, "hmp-tx-v1");
        let h3 = transcript_link(&h2, &e2.frame.frame_digest, "hmp-tx-v1");
        let tx = transcript_verify(
            &[
                TranscriptEntry {
                    prev_hash: g0,
                    frame_digest: e0.frame.frame_digest.clone(),
                    expected_hash: h1.clone(),
                },
                TranscriptEntry {
                    prev_hash: h1,
                    frame_digest: e1.frame.frame_digest.clone(),
                    expected_hash: h2.clone(),
                },
                TranscriptEntry {
                    prev_hash: h2,
                    frame_digest: e2.frame.frame_digest.clone(),
                    expected_hash: h3,
                },
            ],
            "hmp-tx-v1",
        );

        let ch_tokyo = ChannelEntry {
            name: "Taipei HQ <-> Tokyo Sales".to_string(),
            peer: "tokyo-sales (verified)".to_string(),
            badge: "PQ-Hybrid X25519+ML-KEM-768".to_string(),
            dh_step: tpe.dh_step,
            send_count: tpe.ns,
            recv_count: tpe.nr,
            skipped_keys: tyo.skipped_keys.len(),
            replay_status: format!(
                "Window 64 | highest={} | dup_blocked={}",
                r1.highest_seq, !r1_dup.accepted
            ),
            transcript_valid: tx.valid,
            transcript_checked: tx.checked,
            messages: vec![
                MessageLine {
                    sender: "taipei-hq".into(),
                    tag: "DH#1 OOO-delivered".into(),
                    body: d1.plaintext,
                    digest_prefix: e1.frame.frame_digest[..12].into(),
                },
                MessageLine {
                    sender: "taipei-hq".into(),
                    tag: "DH#1 Skipped-Key-Popped".into(),
                    body: d0.plaintext,
                    digest_prefix: e0.frame.frame_digest[..12].into(),
                },
                MessageLine {
                    sender: "tokyo-sales".into(),
                    tag: "DH#2 PCS-Rotated".into(),
                    body: d2.plaintext,
                    digest_prefix: e2.frame.frame_digest[..12].into(),
                },
            ],
        };

        // 2. Enterprise Group Sender Keys with Epoch Rotation (Singapore Hub)
        let grp1 = group_init("grp-seabreeze-treasury", "taipei-hq", 1).expect("grp1");
        let gm1 = group_encrypt(&grp1, "Epoch 1: APAC liquidity summary", "grp").expect("gm1");
        let gd1 = group_decrypt(&grp1, &gm1.frame, "grp").expect("gd1");
        let grp2 = group_rotate(&gm1.state, 2).expect("grp2");
        let gm2 = group_encrypt(&grp2, "Epoch 2: Member revoked; fresh Sender Key active", "grp")
            .expect("gm2");
        let gd2 = group_decrypt(&grp2, &gm2.frame, "grp").expect("gd2");
        let ex_blocked = group_decrypt(&gd1.state, &gm2.frame, "grp").is_err();

        let ch_sg = ChannelEntry {
            name: "Singapore Hub Treasury Group".to_string(),
            peer: "grp-seabreeze-treasury (Sender Keys)".to_string(),
            badge: "Group Epoch 2 Rotated".to_string(),
            dh_step: 2,
            send_count: gm2.state.iteration,
            recv_count: gd2.state.iteration,
            skipped_keys: 0,
            replay_status: format!("Ex-member epoch-1 blocked={ex_blocked}"),
            transcript_valid: true,
            transcript_checked: 2,
            messages: vec![
                MessageLine {
                    sender: "taipei-hq".into(),
                    tag: "Epoch#1 iter=0".into(),
                    body: gd1.plaintext,
                    digest_prefix: gm1.frame.frame_digest[..12].into(),
                },
                MessageLine {
                    sender: "taipei-hq".into(),
                    tag: "Epoch#2 ROTATED".into(),
                    body: gd2.plaintext,
                    digest_prefix: gm2.frame.frame_digest[..12].into(),
                },
            ],
        };

        Self {
            active_pane: 0,
            selected_channel: 0,
            channels: vec![ch_tokyo, ch_sg],
        }
    }

    pub fn current(&self) -> &ChannelEntry {
        &self.channels[self.selected_channel]
    }
}

pub fn render_tui(frame: &mut Frame, state: &SpoonbillTuiState) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(frame.area());

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " heimianpilu v0.1.0 | Black-faced Spoonbill E2E PQ Ratchet Monitor ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "[format: hmp-v1 | XMPP-Ready]",
            Style::default().fg(Color::Green),
        ),
    ]))
    .block(Block::default().borders(Borders::ALL).title("Status"));
    frame.render_widget(header, outer[0]);

    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(28),
            Constraint::Percentage(44),
            Constraint::Percentage(28),
        ])
        .split(outer[1]);

    render_channels_pane(frame, panes[0], state);
    render_messages_pane(frame, panes[1], state);
    render_inspector_pane(frame, panes[2], state);

    let footer = Paragraph::new(
        "Keys: [Tab] Switch Pane  [Up/Down] Select Channel  [q] Quit  |  Pure Rust Zero-OpenSSL",
    )
    .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(footer, outer[2]);
}

fn pane_border_style(active: bool) -> Style {
    if active {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Gray)
    }
}

fn render_channels_pane(frame: &mut Frame, area: Rect, state: &SpoonbillTuiState) {
    let items: Vec<ListItem> = state
        .channels
        .iter()
        .map(|ch| {
            ListItem::new(vec![
                Line::from(Span::styled(
                    ch.name.clone(),
                    Style::default().add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    format!("  {} | DH#{}", ch.badge, ch.dh_step),
                    Style::default().fg(Color::Green),
                )),
            ])
        })
        .collect();
    let mut list_state = ListState::default();
    list_state.select(Some(state.selected_channel));

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(pane_border_style(state.active_pane == 0))
                .title("1. Cross-Border Channels"),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, area, &mut list_state);
}

fn render_messages_pane(frame: &mut Frame, area: Rect, state: &SpoonbillTuiState) {
    let ch = state.current();
    let mut lines = Vec::new();
    for m in &ch.messages {
        lines.push(Line::from(vec![
            Span::styled(
                format!("[{}] ", m.sender),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("({}) ", m.tag), Style::default().fg(Color::Yellow)),
            Span::styled(
                format!("blake3:{}", m.digest_prefix),
                Style::default().fg(Color::DarkGray),
            ),
        ]));
        lines.push(Line::from(format!("  {}", m.body)));
        lines.push(Line::from(""));
    }

    let para = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(pane_border_style(state.active_pane == 1))
                .title("2. E2E Decrypted Stream"),
        );
    frame.render_widget(para, area);
}

fn render_inspector_pane(frame: &mut Frame, area: Rect, state: &SpoonbillTuiState) {
    let ch = state.current();
    let tx_label = if ch.transcript_valid {
        format!("VALID ({} links)", ch.transcript_checked)
    } else {
        "BROKEN".to_string()
    };

    let lines = vec![
        Line::from(format!("Peer: {}", ch.peer)),
        Line::from(format!("Mode: {}", ch.badge)),
        Line::from(""),
        Line::from(format!("DH Ratchet Step: {}", ch.dh_step)),
        Line::from(format!("Send Counter (Ns): {}", ch.send_count)),
        Line::from(format!("Recv Counter (Nr): {}", ch.recv_count)),
        Line::from(format!("Skipped Keys Cache: {}", ch.skipped_keys)),
        Line::from(""),
        Line::from(Span::styled(
            "Anti-Replay Status:",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("  {}", ch.replay_status)),
        Line::from(""),
        Line::from(Span::styled(
            "BLAKE3 Transcript Chain:",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!("  {tx_label}"),
            Style::default().fg(if ch.transcript_valid {
                Color::Green
            } else {
                Color::Red
            }),
        )),
    ];

    let para = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(pane_border_style(state.active_pane == 2))
                .title("3. Protocol Inspector"),
        );
    frame.render_widget(para, area);
}

pub fn run_tui_demo() -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut state = SpoonbillTuiState::build_demo();
    loop {
        terminal.draw(|f| render_tui(f, &state))?;
        if event::poll(Duration::from_millis(120))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => break,
                        KeyCode::Tab => state.active_pane = (state.active_pane + 1) % 3,
                        KeyCode::Up => {
                            if state.selected_channel > 0 {
                                state.selected_channel -= 1;
                            }
                        }
                        KeyCode::Down => {
                            if state.selected_channel + 1 < state.channels.len() {
                                state.selected_channel += 1;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn test_tui_three_pane_render_with_test_backend() {
        let backend = TestBackend::new(120, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        let state = SpoonbillTuiState::build_demo();
        terminal.draw(|f| render_tui(f, &state)).unwrap();

        let buf = terminal.backend().buffer().clone();
        let mut rendered = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                rendered.push_str(buf[(x, y)].symbol());
            }
            rendered.push('\n');
        }
        assert!(rendered.contains("1. Cross-Border Channels"));
        assert!(rendered.contains("2. E2E Decrypted Stream"));
        assert!(rendered.contains("3. Protocol Inspector"));
        assert!(rendered.contains("Taipei HQ"));
        assert!(rendered.contains("PQ-Hybrid"));
        assert!(rendered.contains("VALID (3 links)"));
    }
}
