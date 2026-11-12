//! SQL text contains validated identifiers and fixed syntax only. Values bind.

use super::fact::Value;
use super::migrations::Dialect;
use super::StoreError;

/// Temporary local contract; replace with hv_contracts::ident::SqlIdent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SqlIdent(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IdentError;

impl SqlIdent {
    pub(crate) fn new(name: &str) -> Result<Self, IdentError> {
        let bytes = name.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 63
            || !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
            || !bytes
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
        {
            return Err(IdentError);
        }
        Ok(Self(name.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn quoted(&self) -> String {
        format!("\"{}\"", self.as_str())
    }
}

fn ident(name: &str) -> Result<SqlIdent, StoreError> {
    SqlIdent::new(name).map_err(|_| StoreError::InvalidInput("invalid SQL identifier".to_owned()))
}

fn table_name(dialect: Dialect, table: &str) -> Result<String, StoreError> {
    match dialect {
        Dialect::Sqlite => Ok(ident(table)?.quoted()),
        Dialect::Postgres => {
            let (schema, table) = table.split_once('.').ok_or_else(|| {
                StoreError::InvalidInput("expected a schema-qualified SQL table".to_owned())
            })?;
            Ok(format!(
                "{}.{}",
                ident(schema)?.quoted(),
                ident(table)?.quoted()
            ))
        }
    }
}

pub(super) fn column_names<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<String, StoreError> {
    names
        .into_iter()
        .map(|name| ident(name).map(|name| name.quoted()))
        .collect::<Result<Vec<_>, _>>()
        .map(|names| names.join(", "))
}

/// Build the statement before the adapter prepares or executes it.
/// Parameter ordinals come from positions, never from row values.
pub(super) fn insert_sql(
    dialect: Dialect,
    table: &str,
    columns: &[(&str, Value<'_>)],
) -> Result<String, StoreError> {
    let table = table_name(dialect, table)?;
    let names = column_names(columns.iter().map(|(name, _)| *name))?;
    let mut sql = String::from("INSERT INTO ");
    sql.push_str(&table);
    sql.push_str(" (");
    sql.push_str(&names);
    sql.push_str(") VALUES (");
    for (offset, (_, value)) in columns.iter().enumerate() {
        if offset != 0 {
            sql.push_str(", ");
        }
        let index = (offset + 1).to_string();
        match dialect {
            Dialect::Sqlite => {
                sql.push('?');
                sql.push_str(&index);
            }
            Dialect::Postgres => {
                if matches!(value, Value::Timestamp(_)) {
                    sql.push_str("timestamptz 'epoch' + ");
                }
                sql.push('$');
                sql.push_str(&index);
                sql.push_str(match value {
                    Value::Uuid(_) => "::text::uuid",
                    Value::Timestamp(_) => "::bigint * interval '1 microsecond'",
                    Value::Int16(_) => "::smallint",
                    Value::Int32(_) => "::integer",
                    Value::Int64(_) => "::bigint",
                    Value::Text(_) => "::text",
                    Value::Bool(_) => "::boolean",
                });
            }
        }
    }
    sql.push(')');
    Ok(sql)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn identifier_acceptance_and_refusal_key_sets() {
        let longest = "a".repeat(63);
        let too_long = "a".repeat(64);
        let cases = [
            ("empty", "", false),
            ("underscore", "_", true),
            ("letter", "a", true),
            ("digits_after_first", "a0123456789", true),
            ("alphabet", "abcdefghijklmnopqrstuvwxyz_", true),
            ("leading_underscore", "_a0", true),
            ("length_63", longest.as_str(), true),
            ("length_64", too_long.as_str(), false),
            ("uppercase", "A", false),
            ("mixed_case", "aB", false),
            ("leading_digit", "0a", false),
            ("quote", "a\"b", false),
            ("single_quote", "a'b", false),
            ("space", "a b", false),
            ("newline", "a\n", false),
            ("nul", "a\0", false),
            ("unicode", "é", false),
            ("dot", "a.b", false),
            ("semicolon", "a;drop", false),
            ("dash", "a-b", false),
            ("dollar", "a$b", false),
        ];
        let accepted: BTreeSet<_> = cases
            .iter()
            .filter_map(|(key, name, _)| SqlIdent::new(name).ok().map(|_| *key))
            .collect();
        let refused: BTreeSet<_> = cases
            .iter()
            .filter_map(|(key, name, _)| SqlIdent::new(name).err().map(|_| *key))
            .collect();
        assert_eq!(
            accepted,
            BTreeSet::from([
                "alphabet",
                "digits_after_first",
                "leading_underscore",
                "length_63",
                "letter",
                "underscore",
            ])
        );
        assert_eq!(
            refused,
            BTreeSet::from([
                "dash",
                "dollar",
                "dot",
                "empty",
                "leading_digit",
                "length_64",
                "mixed_case",
                "newline",
                "nul",
                "quote",
                "semicolon",
                "single_quote",
                "space",
                "unicode",
                "uppercase",
            ])
        );
        for (_, name, valid) in cases {
            if valid {
                let ident = SqlIdent::new(name).unwrap();
                assert_eq!(ident.as_str(), name);
                assert_eq!(ident.quoted(), format!("\"{name}\""));
            }
        }
    }

    #[test]
    fn values_cannot_change_statement_text() {
        for dialect in Dialect::ALL {
            let table = match dialect {
                Dialect::Sqlite => "records",
                Dialect::Postgres => "hv_inference.records",
            };
            let plain = insert_sql(dialect, table, &[("value", Value::Text(Some("plain")))]);
            let hostile = insert_sql(
                dialect,
                table,
                &[("value", Value::Text(Some("'); DROP TABLE records; --")))],
            );
            assert_eq!(hostile, plain);
        }
    }
}
