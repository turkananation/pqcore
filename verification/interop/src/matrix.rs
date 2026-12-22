//! Result matrix shared by every interoperability peer.

/// Outcome of one interoperability case.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Status {
    /// Executed and the byte contract held.
    Pass,
    /// Executed and the byte contract failed; the string is the exact error.
    Fail(String),
    /// Not executable on this host; the string is the exact reason.
    Unavailable(String),
    /// Executable but intentionally not run (for example a slow parameter
    /// set); the string is the exact reason.
    Skipped(String),
}

impl Status {
    /// Short label used in the Markdown matrix.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail(_) => "FAIL",
            Self::Unavailable(_) => "UNAVAILABLE",
            Self::Skipped(_) => "SKIP",
        }
    }

    /// Detail text rendered after the label.
    pub fn detail(&self) -> &str {
        match self {
            Self::Pass => "",
            Self::Fail(detail) | Self::Unavailable(detail) | Self::Skipped(detail) => detail,
        }
    }
}

/// One matrix row: implementation x algorithm x parameter set x direction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    /// Peer implementation, for example `RustCrypto ml-kem 0.3.8`.
    pub implementation: &'static str,
    /// Algorithm family, for example `ML-KEM`.
    pub algorithm: &'static str,
    /// Parameter set, for example `ML-KEM-768`.
    pub parameter_set: &'static str,
    /// Direction or property under test.
    pub direction: &'static str,
    /// Outcome.
    pub status: Status,
}

/// Ordered collection of interoperability rows.
#[derive(Clone, Debug, Default)]
pub struct Matrix {
    rows: Vec<Row>,
}

impl Matrix {
    /// Creates an empty matrix.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one row.
    pub fn record(
        &mut self,
        implementation: &'static str,
        algorithm: &'static str,
        parameter_set: &'static str,
        direction: &'static str,
        status: Status,
    ) {
        self.rows.push(Row {
            implementation,
            algorithm,
            parameter_set,
            direction,
            status,
        });
    }

    /// Runs one case and records `Pass` or `Fail`.
    pub fn check(
        &mut self,
        implementation: &'static str,
        algorithm: &'static str,
        parameter_set: &'static str,
        direction: &'static str,
        case: impl FnOnce() -> Result<(), String>,
    ) {
        let status = match case() {
            Ok(()) => Status::Pass,
            Err(detail) => Status::Fail(detail),
        };
        self.record(implementation, algorithm, parameter_set, direction, status);
    }

    /// Records an unavailable peer or parameter set.
    pub fn unavailable(
        &mut self,
        implementation: &'static str,
        algorithm: &'static str,
        parameter_set: &'static str,
        direction: &'static str,
        reason: impl Into<String>,
    ) {
        self.record(
            implementation,
            algorithm,
            parameter_set,
            direction,
            Status::Unavailable(reason.into()),
        );
    }

    /// Records an intentionally skipped case.
    pub fn skipped(
        &mut self,
        implementation: &'static str,
        algorithm: &'static str,
        parameter_set: &'static str,
        direction: &'static str,
        reason: impl Into<String>,
    ) {
        self.record(
            implementation,
            algorithm,
            parameter_set,
            direction,
            Status::Skipped(reason.into()),
        );
    }

    /// All recorded rows.
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// Rows whose status is [`Status::Fail`].
    pub fn failures(&self) -> impl Iterator<Item = &Row> {
        self.rows
            .iter()
            .filter(|row| matches!(row.status, Status::Fail(_)))
    }

    /// Number of rows with the given status label.
    pub fn count(&self, label: &str) -> usize {
        self.rows
            .iter()
            .filter(|row| row.status.label() == label)
            .count()
    }

    /// Renders the matrix as a machine-readable JSON array.
    pub fn to_json(&self) -> String {
        let mut out = String::from("[\n");
        for (index, row) in self.rows.iter().enumerate() {
            out.push_str(&format!(
                "  {{\"implementation\": {}, \"algorithm\": {}, \"parameter_set\": {}, \
                 \"direction\": {}, \"status\": {}, \"detail\": {}}}{}\n",
                json_string(row.implementation),
                json_string(row.algorithm),
                json_string(row.parameter_set),
                json_string(row.direction),
                json_string(row.status.label()),
                json_string(row.status.detail()),
                if index.wrapping_add(1) == self.rows.len() {
                    ""
                } else {
                    ","
                },
            ));
        }
        out.push_str("]\n");
        out
    }

    /// Renders the matrix as a GitHub-flavored Markdown table.
    pub fn to_markdown(&self) -> String {
        let mut out = String::from(
            "| Implementation | Algorithm | Parameter set | Direction | Result | Detail |\n\
             | --- | --- | --- | --- | --- | --- |\n",
        );
        for row in &self.rows {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                row.implementation,
                row.algorithm,
                row.parameter_set,
                row.direction,
                row.status.label(),
                escape_cell(row.status.detail()),
            ));
        }
        out
    }
}

fn escape_cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len().wrapping_add(2));
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if u32::from(control) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", u32::from(control)));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_counts() {
        let mut matrix = Matrix::new();
        matrix.check("peer", "ML-KEM", "ML-KEM-512", "keygen", || Ok(()));
        matrix.check("peer", "ML-KEM", "ML-KEM-512", "decaps", || {
            Err("mismatch".into())
        });
        matrix.unavailable("native", "ML-KEM", "ML-KEM-512", "encaps", "no PQ backend");
        assert_eq!(matrix.count("PASS"), 1);
        assert_eq!(matrix.count("FAIL"), 1);
        assert_eq!(matrix.count("UNAVAILABLE"), 1);
        assert_eq!(matrix.failures().count(), 1);
        let markdown = matrix.to_markdown();
        assert!(markdown.contains("| peer | ML-KEM | ML-KEM-512 | decaps | FAIL | mismatch |"));

        let json = matrix.to_json();
        assert!(json.starts_with("[\n"));
        assert!(json.contains("\"status\": \"PASS\""));
        assert!(json.contains("\"detail\": \"no PQ backend\""));
        assert!(json.trim_end().ends_with(']'));
    }

    #[test]
    fn json_escapes_control_characters() {
        let mut matrix = Matrix::new();
        matrix.record(
            "peer",
            "ML-KEM",
            "ML-KEM-512",
            "encaps",
            Status::Fail("quote \" and \\ and\ttab".into()),
        );
        let json = matrix.to_json();
        assert!(json.contains("quote \\\" and \\\\ and\\ttab"));
    }
}
