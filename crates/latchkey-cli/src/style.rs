//! Table layout (`boxed` vs `plain`) and terminal rendering (`cmd/latchkey/style.go`).

use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TableLayout {
    #[default]
    Boxed,
    Plain,
}

impl TableLayout {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "boxed" => Some(Self::Boxed),
            "plain" => Some(Self::Plain),
            _ => None,
        }
    }
}

/// Renders a table with `headers` and `rows` in either `Boxed` (`╭─┬─╮`) or `Plain` (2-space aligned, no headers) mode.
pub fn render_table(layout: TableLayout, headers: &[&str], rows: &[Vec<String>]) -> String {
    let cols = headers.len();
    if cols == 0 {
        return String::new();
    }
    let mut widths = vec![0usize; cols];
    if layout == TableLayout::Boxed {
        for (i, h) in headers.iter().enumerate() {
            widths[i] = widths[i].max(h.chars().count());
        }
    }
    for row in rows {
        for (i, cell) in row.iter().enumerate().take(cols) {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }

    let mut out = String::new();
    match layout {
        TableLayout::Plain => {
            for row in rows {
                for (i, cell) in row.iter().enumerate().take(cols) {
                    if i + 1 < cols {
                        let pad = widths[i].saturating_sub(cell.chars().count());
                        let _ = write!(out, "{cell}{}  ", " ".repeat(pad));
                    } else {
                        let _ = write!(out, "{cell}");
                    }
                }
                out.push('\n');
            }
        }
        TableLayout::Boxed => {
            // Top border: ╭───┬───╮
            out.push('╭');
            for (i, &w) in widths.iter().enumerate() {
                out.push_str(&"─".repeat(w + 2));
                out.push(if i + 1 < cols { '┬' } else { '╮' });
            }
            out.push('\n');

            // Header row
            out.push('│');
            for (i, h) in headers.iter().enumerate() {
                let pad = widths[i].saturating_sub(h.chars().count());
                let _ = write!(out, " {h}{} │", " ".repeat(pad));
            }
            out.push('\n');

            // Header separator: ├───┼───┤
            out.push('├');
            for (i, &w) in widths.iter().enumerate() {
                out.push_str(&"─".repeat(w + 2));
                out.push(if i + 1 < cols { '┼' } else { '┤' });
            }
            out.push('\n');

            // Data rows
            for row in rows {
                out.push('│');
                for (i, &w) in widths.iter().enumerate() {
                    let cell = row.get(i).map_or("", String::as_str);
                    let pad = w.saturating_sub(cell.chars().count());
                    let _ = write!(out, " {cell}{} │", " ".repeat(pad));
                }
                out.push('\n');
            }

            // Bottom border: ╰───┴───╯
            out.push('╰');
            for (i, &w) in widths.iter().enumerate() {
                out.push_str(&"─".repeat(w + 2));
                out.push(if i + 1 < cols { '┴' } else { '╯' });
            }
            out.push('\n');
        }
    }
    out
}

pub fn format_active(active: bool) -> &'static str {
    if active { "active" } else { "inactive" }
}
