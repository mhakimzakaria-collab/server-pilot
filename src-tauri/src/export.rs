//! Local export helpers. The backend opens the native Windows Save dialog itself, so the renderer
//! never supplies a filesystem path. CSV cells are neutralised against spreadsheet formula injection.
use crate::error::{AppError, AppResult};
use std::io::Write;
use std::path::PathBuf;

/// Encodes one CSV cell: values starting with = + - @ TAB or CR are prefixed with `'` so spreadsheets
/// treat them as text; quotes/commas/newlines are quoted per RFC 4180.
pub fn csv_cell(value: &str) -> String {
    let neutral = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{value}") } else { value.to_string() };
    if neutral.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutral.replace('"', "\"\""))
    } else {
        neutral
    }
}

pub fn csv_line(cells: &[String]) -> String {
    let mut line = cells.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(",");
    line.push_str("\r\n");
    line
}

pub fn json_cell(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub fn safe_file_name(name: &str, default: &str) -> String {
    let cleaned: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ') { c } else { '_' }).take(120).collect();
    let cleaned = cleaned.trim().trim_start_matches('.').to_string();
    if cleaned.is_empty() { default.to_string() } else { cleaned }
}

/// Asks the user where to save (native dialog). Returns `None` when cancelled.
/// `SERVERPILOT_EXPORT_DIR` (automated tests only) bypasses the dialog and writes into that folder.
pub async fn choose_path(app: &tauri::AppHandle, default_name: &str, filter: (&str, &[&str])) -> AppResult<Option<PathBuf>> {
    let name = safe_file_name(default_name, "export");
    if let Some(dir) = std::env::var_os("SERVERPILOT_EXPORT_DIR") {
        return Ok(Some(PathBuf::from(dir).join(name)));
    }
    use tauri_plugin_dialog::DialogExt;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let exts: Vec<&str> = filter.1.to_vec();
    app.dialog().file().set_title("Export").set_file_name(&name).add_filter(filter.0, &exts).save_file(move |p| {
        let _ = tx.send(p);
    });
    let picked = rx.await.map_err(|_| AppError::internal("Save dialog closed unexpectedly."))?;
    match picked {
        None => Ok(None),
        Some(fp) => fp.into_path().map(Some).map_err(|_| AppError::invalid("The selected location is not a local file path.")),
    }
}

/// Writes bytes via a temp file + rename.
pub fn write_file(path: &PathBuf, bytes: &[u8]) -> AppResult<()> {
    crate::storage::atomic_write(path, bytes)
}

/// Streaming CSV writer for large exports (rows are written as they are produced).
pub struct CsvFile {
    file: std::io::BufWriter<std::fs::File>,
    tmp: PathBuf,
    path: PathBuf,
    pub rows: u64,
}
impl CsvFile {
    pub fn create(path: PathBuf, header: &[&str]) -> AppResult<Self> {
        let tmp = path.with_extension("csv.part");
        let file = std::fs::File::create(&tmp).map_err(|e| AppError::new("local_error", format!("Cannot create export file: {e}")))?;
        let mut me = Self { file: std::io::BufWriter::new(file), tmp, path, rows: 0 };
        // UTF-8 BOM so Excel detects the encoding.
        me.file.write_all(b"\xEF\xBB\xBF").map_err(io)?;
        me.file.write_all(csv_line(&header.iter().map(|s| s.to_string()).collect::<Vec<_>>()).as_bytes()).map_err(io)?;
        Ok(me)
    }
    pub fn row(&mut self, cells: &[String]) -> AppResult<()> {
        self.rows += 1;
        self.file.write_all(csv_line(cells).as_bytes()).map_err(io)
    }
    pub fn finish(mut self) -> AppResult<(PathBuf, u64)> {
        self.file.flush().map_err(io)?;
        drop(self.file);
        std::fs::rename(&self.tmp, &self.path).map_err(io)?;
        Ok((self.path, self.rows))
    }
}
fn io(e: std::io::Error) -> AppError {
    AppError::new("local_error", format!("Export write failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn csv_cells_are_quoted_and_formula_safe() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_cell("+1"), "'+1");
        assert_eq!(csv_cell("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_cell("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(safe_file_name("../../evil:name.csv", "x"), "_.._evil_name.csv");
    }
    #[test]
    fn streaming_writer_produces_bom_header_and_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = CsvFile::create(dir.path().join("a.csv"), &["t", "msg"]).unwrap();
        f.row(&["1".into(), "-cmd".into()]).unwrap();
        let (path, rows) = f.finish().unwrap();
        assert_eq!(rows, 1);
        assert_eq!(std::fs::read(path).unwrap(), b"\xEF\xBB\xBFt,msg\r\n1,'-cmd\r\n");
    }
}
