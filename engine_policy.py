"""Human-facing engine context for the prototype permission policy."""
ENGINE_GUIDANCE = {
 "PostgreSQL": {
  "scope":"Table privileges plus schema and connection prerequisites.",
  "levels":{"Read":"SELECT on the table; schema USAGE and a usable database connection are prerequisites.",
            "Write":"SELECT, INSERT, UPDATE and DELETE on the table; sequence privileges may also be needed.",
            "Manage":"Sample bundle of row privileges plus ownership-related structural capabilities. Structural changes depend on ownership."},
  "caveats":["Ownership controls structural changes such as altering or dropping an object.",
             "Role membership and inheritance settings affect which privileges are available.",
             "Row-level security can further restrict which rows are visible."],
  "source":"https://www.postgresql.org/docs/current/ddl-priv.html",
  "title":"PostgreSQL privilege documentation"
 },
 "SQL Server": {
  "scope":"Permissions are evaluated at server, database, schema and object scopes.",
  "levels":{"Read":"SELECT at the relevant table or an encompassing scope.",
            "Write":"Sample bundle of SELECT, INSERT, UPDATE and DELETE.",
            "Manage":"Sample bundle of data permissions plus ALTER at the relevant object scope; actual requirements depend on the operation."},
  "caveats":["GRANT, DENY and REVOKE have distinct meanings. REVOKE removes a permission statement.",
             "Permission evaluation includes broader scopes and role memberships.",
             "DENY rules, their exceptions, and ownership must be evaluated before claiming effective access."],
  "source":"https://learn.microsoft.com/en-us/sql/relational-databases/security/permissions-database-engine?view=sql-server-ver17",
  "title":"SQL Server permission documentation"
 },
 "MySQL": {
  "scope":"Privileges can apply at global, database, table and column scopes.",
  "levels":{"Read":"SELECT at the applicable scope.",
            "Write":"Sample bundle of SELECT, INSERT, UPDATE and DELETE.",
            "Manage":"Sample bundle of row privileges and ALTER. Other structural operations require their corresponding privileges."},
  "caveats":["The privileges used by a session depend on its active roles.",
             "Account identity includes both user and host.",
             "Global privileges, object-level grants and partial-revoke settings affect evaluation."],
  "source":"https://dev.mysql.com/doc/refman/8.4/en/privileges-provided.html",
  "title":"MySQL privilege documentation"
 }
}

def engine_context(engine, level=None):
    guidance=ENGINE_GUIDANCE.get(engine)
    if guidance is None:
        return dict(scope="Engine semantics have not been mapped.",description="Native evaluation unknown.",caveats=["An engine-specific connector is required to validate access."],source=None,title=None)
    return dict(guidance,description=guidance["levels"].get(level,"Select a policy level to inspect its native interpretation."))
