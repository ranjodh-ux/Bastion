"""Permission paths, reversible grant-impact previews and evidence-based risk flags."""
import time
from risk_model import risk_flags
from flask import abort, flash, redirect, render_template, request, url_for

def membership_paths(db, user_id, principal_id):
    return [row["path"] for row in db().execute("""
        WITH RECURSIVE paths(principal_id,path,visited) AS (
          SELECT p.id,p.kind || ' ' || p.name,'/' || p.id || '/'
          FROM user_memberships m JOIN access_principals p ON p.id=m.principal_id WHERE m.user_id=?
          UNION ALL
          SELECT p.id,paths.path || ' > ' || p.kind || ' ' || p.name,paths.visited || p.id || '/'
          FROM paths JOIN principal_memberships m ON m.member_id=paths.principal_id
          JOIN access_principals p ON p.id=m.parent_id
          WHERE instr(paths.visited,'/' || p.id || '/')=0
        ) SELECT path FROM paths WHERE principal_id=? ORDER BY path
    """,(user_id,principal_id)).fetchall()]

def install_insights(app,db,actor,admin_only,log):
    @app.get("/impact/<kind>/<int:ident>")
    @admin_only
    def grant_impact(kind,ident):
        if kind not in ("direct","inherited"):
            abort(404)
        table="grants" if kind=="direct" else "role_grants"
        source_kind="Direct" if kind=="direct" else "Inherited"
        # A savepoint gives the preview the exact same calculation as a real change.
        # Every hypothetical write is rolled back, including when rendering fails.
        db().execute("SAVEPOINT impact_preview")
        try:
            grant=db().execute(f"SELECT * FROM {table} WHERE id=?",(ident,)).fetchone()
            if grant is None:
                abort(404)
            before=db().execute("""
                SELECT e.*,u.name,u.email,a.name asset_name FROM effective_permissions e
                JOIN users u ON u.id=e.user_id JOIN assets a ON a.id=e.asset_id
                WHERE EXISTS (SELECT 1 FROM access_sources s WHERE s.user_id=e.user_id
                  AND s.asset_id=e.asset_id AND s.source_kind=? AND s.id=?)
                ORDER BY u.name
            """,(source_kind,ident)).fetchall()
            db().execute(f"UPDATE {table} SET status='Revoked' WHERE id=?",(ident,))
            impacts=[]
            for row in before:
                after=db().execute("SELECT * FROM effective_permissions WHERE user_id=? AND asset_id=?",
                                   (row["user_id"],row["asset_id"])).fetchone()
                sources=db().execute("SELECT * FROM access_sources WHERE user_id=? AND asset_id=? ORDER BY source_kind,id",
                                     (row["user_id"],row["asset_id"])).fetchall()
                impacts.append(dict(before=dict(row),after=dict(after) if after else None,sources=[dict(s) for s in sources]))
        finally:
            db().execute("ROLLBACK TO impact_preview")
            db().execute("RELEASE impact_preview")
        return render_template("impact.html",page="grant impact",kind=kind,grant=grant,impacts=impacts)

    @app.route("/risks",methods=["GET","POST"])
    @admin_only
    def risk_center():
        if request.method=="POST":
            user_id=request.form.get("user_id")
            asset_id=request.form.get("asset_id")
            expected=request.form.get("expected_level") or None
            shared=request.form.get("shared_credentials")
            evidence=request.form.get("evidence","").strip()
            if expected not in (None,"Read","Write","Manage") or shared not in ("","0","1") or not 10<=len(evidence)<=1000:
                abort(400,"Choose valid assessment values and record evidence of 10-1000 characters.")
            if not db().execute("SELECT 1 FROM users WHERE id=?",(user_id,)).fetchone() or not db().execute("SELECT 1 FROM assets WHERE id=?",(asset_id,)).fetchone():
                abort(400,"Select a registered person and database object.")
            days=request.form.get("inactive_days","").strip()
            try:
                days=int(days) if days else None
            except ValueError:
                abort(400,"Enter a whole number of inactive days, or leave it unknown.")
            if days is not None and not 0<=days<=36500:
                abort(400,"Inactive days must be between 0 and 36500.")
            last_used=int(time.time())-days*86400 if days is not None else None
            shared_value=int(shared) if shared else None
            with db():
                db().execute("""
                  INSERT INTO risk_assessments(user_id,asset_id,last_used_at,expected_level,shared_credentials,evidence,recorded_by)
                  VALUES(?,?,?,?,?,?,?)
                  ON CONFLICT(user_id,asset_id) DO UPDATE SET last_used_at=excluded.last_used_at,
                    expected_level=excluded.expected_level,shared_credentials=excluded.shared_credentials,
                    evidence=excluded.evidence,recorded_by=excluded.recorded_by,recorded_at=unixepoch()
                """,(user_id,asset_id,last_used,expected,shared_value,evidence,actor()["id"]))
                log("Risk assessment recorded",f"Object #{asset_id}: {evidence}",user_id)
            flash("Assessment saved. Risk flags have been recalculated from current access.")
            return redirect(url_for("risk_center"))
        rows=db().execute("""
          SELECT e.*,u.name,u.email,a.name asset_name,a.engine,r.last_used_at,r.expected_level,
            r.shared_credentials,r.evidence,r.recorded_at,ad.email assessed_by
          FROM effective_permissions e JOIN users u ON u.id=e.user_id JOIN assets a ON a.id=e.asset_id
          LEFT JOIN risk_assessments r ON r.user_id=e.user_id AND r.asset_id=e.asset_id
          LEFT JOIN admins ad ON ad.id=r.recorded_by ORDER BY u.name,a.name
        """).fetchall()
        findings=[]
        unknown=0
        for row in rows:
            if row["recorded_at"] is None:
                unknown+=1
            for finding in risk_flags(dict(row)):
                findings.append(dict(finding,access=dict(row)))
        history=db().execute("SELECT r.id,r.user_id,r.asset_id,r.risk_type,r.result,r.happened,u.name,a.name asset_name FROM risk_actions r JOIN users u ON u.id=r.user_id JOIN assets a ON a.id=r.asset_id WHERE r.id IN (SELECT MAX(id) FROM risk_actions GROUP BY user_id,asset_id,risk_type) ORDER BY r.id DESC").fetchall()
        return render_template("risks.html",page="risk center",findings=findings,unknown=unknown,coverage=rows,history=history,
            users=db().execute("SELECT id,name,email FROM users ORDER BY name").fetchall(),
            assets=db().execute("SELECT * FROM assets ORDER BY name").fetchall())
