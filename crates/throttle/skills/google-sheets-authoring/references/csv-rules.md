# CSV rules for a clean Sheets conversion

- Encoding UTF-8 without a byte-order mark.
- One header row; unique, non-empty column names.
- Comma separator; quote fields that contain commas, quotes or newlines, and
  double any embedded quote (`"a ""quoted"" word"`).
- No thousands separators (`12500`, not `12,500`); a decimal point, never a
  decimal comma.
- Dates as `YYYY-MM-DD`, times as `HH:MM:SS`, timestamps as RFC 3339.
- Leading zeros that matter (IDs, postcodes): prefix the value with `'` or
  author XLSX with a text format instead.
