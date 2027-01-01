// Copyright 2026 Cubo Contributors
// SPDX-License-Identifier: Apache-2.0
// Modified to exercise PostgreSQL transaction scope and incomplete analysis.

use super::{Incomplete, IncompleteReason, check_postgres_migration};

fn check_lines(sql: &str) -> Result<Vec<usize>, Incomplete> {
    check_postgres_migration(sql).map(|findings| {
        findings
            .into_iter()
            .map(|finding| {
                assert!(sql[finding.span].eq_ignore_ascii_case("CREATE"));
                finding.line
            })
            .collect()
    })
}

#[test]
fn reports_concurrent_create_only_inside_explicit_transactions() {
    let sql = "\
CREATE INDEX CONCURRENTLY outside_first ON items (id);
bEgIn WoRk;
CREATE INDEX ordinary ON items (name);
cReAtE UnIqUe INDEX /* modifier */ cOnCuRrEnTlY IF NOT EXISTS inside_unique ON items (id);
COMMIT TRANSACTION;
CREATE UNIQUE INDEX CONCURRENTLY outside_middle ON items (name);
START TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ WRITE;
CREATE
INDEX CONCURRENTLY inside_plain ON items (id);
SELECT 1; CREATE INDEX CONCURRENTLY another_inside ON items (id);
ROLLBACK;
CREATE INDEX CONCURRENTLY outside_last ON items (id)";
    assert_eq!(check_lines(sql), Ok(vec![4, 8, 10]));
}

#[test]
fn transaction_aliases_chain_and_savepoints_preserve_scope_as_written() {
    let sql = "\
BEGIN; SAVEPOINT local;
ROLLBACK TRANSACTION TO SAVEPOINT local;
CREATE INDEX CONCURRENTLY first_inside ON items (id);
COMMIT AND CHAIN;
CREATE INDEX CONCURRENTLY second_inside ON items (id);
ROLLBACK WORK AND CHAIN;
CREATE INDEX CONCURRENTLY third_inside ON items (id);
END WORK AND NO CHAIN;
CREATE INDEX CONCURRENTLY first_outside ON items (id);
BEGIN; ABORT TRANSACTION;
CREATE INDEX CONCURRENTLY second_outside ON items (id);
BEGIN; PREPARE TRANSACTION 'job';
CREATE INDEX CONCURRENTLY third_outside ON items (id);
COMMIT PREPARED 'job';
ROLLBACK PREPARED 'other';
CREATE INDEX CONCURRENTLY fourth_outside ON items (id);";
    assert_eq!(check_lines(sql), Ok(vec![3, 5, 7]));
}

#[test]
fn ignores_statement_text_in_comments_strings_and_identifiers() {
    let sql = r#"-- BEGIN; CREATE INDEX CONCURRENTLY decoy ON items (id);
/* outer /* BEGIN; */ CREATE INDEX CONCURRENTLY decoy ON items (id); */
SELECT 'BEGIN; it''s text; CREATE INDEX CONCURRENTLY decoy ON items (id);';
SELECT "BEGIN; ""COMMIT""; CREATE INDEX CONCURRENTLY decoy ON items (id);";
SELECT E'it\'s; BEGIN; CREATE INDEX CONCURRENTLY decoy ON items (id);';
SELECT e'a''b\\', $1, tag$part;
DO $$ BEGIN RAISE NOTICE 'CREATE INDEX CONCURRENTLY decoy'; END $$;
DO $bödy$
BEGIN
    RAISE NOTICE 'COMMIT; CREATE INDEX CONCURRENTLY decoy ON items (id);';
END
$bödy$;
CREATE INDEX CONCURRENTLY outside ON items (id);
BEGIN TRANSACTION;
SELECT $quoted$ROLLBACK;$$;$QUOTED$;$quoted$;
SELECT E'escaped\\'; -- COMMIT
CREATE INDEX "CONCURRENTLY" ON items (id);
CREATE INDEX CONCURRENTLY real ON "items; quotes" (id);
CREATE FUNCTION f() RETURNS text LANGUAGE SQL AS $fn$
    SELECT 'ROLLBACK; CREATE INDEX CONCURRENTLY decoy ON items (id);';
$fn$;
COMMIT;"#;
    assert_eq!(check_lines(sql), Ok(vec![18]));
}

#[test]
fn leaves_other_ddl_and_noncommand_uses_out_of_scope() {
    let sql = "\
BEGIN;
DROP INDEX CONCURRENTLY old_idx;
REINDEX INDEX CONCURRENTLY another_idx;
CREATE UNIQUE INDEX plain ON items (id);
SELECT create$index, concurrently_named FROM items;
SELECT 'CREATE' AS \"INDEX\";
COMMIT;";
    assert_eq!(check_postgres_migration(sql), Ok(Vec::new()));
}

#[test]
fn handles_parenthesized_commands_without_splitting_the_outer_statement() {
    let sql = "\
BEGIN;
CREATE RULE copy_insert AS ON INSERT TO items DO ALSO (
    INSERT INTO audit (id) VALUES (NEW.id);
    INSERT INTO history (id) VALUES (NEW.id);
);
CREATE INDEX CONCURRENTLY by_name ON items ((lower(name))) WHERE id > 1;
COMMIT;";
    assert_eq!(check_lines(sql), Ok(vec![6]));
}

#[test]
fn preserves_line_locations_and_analyzes_the_last_command_without_a_semicolon() {
    let sql = "-- start\rBEGIN;-- mixed endings\r\n\
               \nCREATE INDEX CONCURRENTLY last_command ON items (id);\nCOMMIT";
    assert_eq!(check_lines(sql), Ok(vec![4]));

    let sql = "BEGIN; CREATE INDEX CONCURRENTLY a ON items (id); \
               CREATE UNIQUE INDEX CONCURRENTLY b ON items (name); ROLLBACK;";
    assert_eq!(check_lines(sql), Ok(vec![1, 1]));
}

#[test]
fn rejects_unresolved_transaction_boundaries_then_repeats_the_clean_control() {
    let control = "BEGIN; CREATE INDEX ordinary ON items (id); COMMIT; \
                   CREATE INDEX CONCURRENTLY outside ON items (id);";
    let clean = check_postgres_migration(control);
    assert_eq!(clean, Ok(Vec::new()));
    use IncompleteReason::{InvalidTransactionCommand, UnclosedTransaction};
    for (sql, line, reason) in [
        ("BEGIN;\nSELECT 1;", 1, UnclosedTransaction),
        (
            "BEGIN;\nCREATE INDEX CONCURRENTLY open ON items (id);",
            1,
            UnclosedTransaction,
        ),
        (
            "BEGIN /* missing semicolon */\nCREATE INDEX CONCURRENTLY skipped ON items (id); COMMIT;",
            1,
            InvalidTransactionCommand,
        ),
        (
            "START /* comment */ TRANSACTION bogus; ROLLBACK;",
            1,
            InvalidTransactionCommand,
        ),
        ("START WORK; ROLLBACK;", 1, InvalidTransactionCommand),
        (
            "BEGIN;\nCOMMIT extra; ROLLBACK;",
            2,
            InvalidTransactionCommand,
        ),
        (
            "BEGIN;\nROLLBACK /* partial */ TO SAVEPOINT; COMMIT;",
            2,
            InvalidTransactionCommand,
        ),
        ("BEGIN;\nCOMMIT AND CHAIN;", 2, UnclosedTransaction),
    ] {
        let error = check_postgres_migration(sql).expect_err(sql);
        assert_eq!(error, Incomplete { line, reason }, "{sql}");
        assert_eq!(check_postgres_migration(control), clean);
    }
}

#[test]
fn reports_byte_spans_in_order_after_comments_and_partial_rollback() {
    let sql = "/* café */ START /* ; */ TRANSACTION READ WRITE;\n\
               SAVEPOINT \"pause\"; ROLLBACK /* ; */ TO \"pause\";\n\
               cReAtE /* ; */ UNIQUE INDEX CONCURRENTLY a ON items (id); \
               CREATE INDEX /* ; */ CONCURRENTLY b ON items (name);\n\
               ROLLBACK WORK; CREATE INDEX CONCURRENTLY outside ON items (id);";
    let findings = check_postgres_migration(sql).unwrap();
    let first = sql.find("cReAtE").unwrap();
    let second = sql.find("CREATE INDEX /*").unwrap();
    assert_eq!(
        findings
            .into_iter()
            .map(|finding| (finding.line, finding.span))
            .collect::<Vec<_>>(),
        [(3, first..first + 6), (3, second..second + 6)]
    );
}

#[test]
fn does_not_treat_incomplete_lexing_as_a_completed_scan() {
    let prefix = "BEGIN;\nCREATE INDEX CONCURRENTLY observed ON items (id);\n";
    for (tail, reason) in [
        (
            "/* outer /* inner */",
            IncompleteReason::UnterminatedBlockComment,
        ),
        ("SELECT 'unclosed", IncompleteReason::UnterminatedString),
        (
            "SELECT \"unclosed",
            IncompleteReason::UnterminatedIdentifier,
        ),
        (
            "SELECT $body$ unclosed",
            IncompleteReason::UnterminatedDollarQuote,
        ),
        (
            r"SELECT '\'; COMMIT;",
            IncompleteReason::AmbiguousStringEscape,
        ),
        ("SELECT (1;", IncompleteReason::UnbalancedParentheses),
        ("SELECT 1);", IncompleteReason::UnbalancedParentheses),
    ] {
        assert_eq!(
            check_postgres_migration(&format!("{prefix}{tail}")),
            Err(Incomplete { line: 3, reason }),
            "{tail}"
        );
    }
}

#[test]
fn unsupported_statement_streams_return_incomplete() {
    for (sql, reason) in [
        ("\\i more.sql\n", IncompleteReason::ClientCommand),
        (
            "COPY items (id) FROM STDIN;\nBEGIN; CREATE INDEX CONCURRENTLY literal\n\\.\n",
            IncompleteReason::CopyFromStdin,
        ),
        (
            "CREATE OR REPLACE PROCEDURE p() LANGUAGE SQL BEGIN ATOMIC SELECT 1; END;",
            IncompleteReason::AtomicBlock,
        ),
    ] {
        assert_eq!(
            check_postgres_migration(sql),
            Err(Incomplete { line: 1, reason }),
            "{sql}"
        );
    }
}
