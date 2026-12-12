"""Persistent investigation evidence and transactional remediation."""
import json
import time
from flask import abort, flash, redirect, render_template, request, url_for
from insights import membership_paths
from risk_model import RANK, RISK_TITLES, risk_flags

def install_investigation(app,db,actor,admin_only,log):
    def snapshot(user_id,asset_id):
        assessment=db().execute("SELECT * FROM risk_assessments WHERE user_id=? AND asset_id=?",(user_id,asset_id)).fetchone()
        effective=db().execute("SELECT * FROM effective_permissions WHERE user_id=? AND asset_id=?",(user_id,asset_id)).fetchone()
        result=dict(assessment) if assessment else {}
        result.update(level=effective["level"] if effective else None,source_count=effective["source_count"] if effective else 0)
        sources=[]
        for row in db().execute("SELECT * FROM access_sources WHERE user_id=? AND asset_id=? ORDER BY source_kind,id",(user_id,asset_id)):
            source=dict(row)
            source["paths"]=membership_paths(db,user_id,row["principal_id"]) if row["source_kind"]=="Inherited" else []
            sources.append(source)
        result["sources"]=sources
        result["all_access"]=[dict(row) for row in db().execute("SELECT e.*,a.name asset_name FROM effective_permissions e JOIN assets a ON a.id=e.asset_id WHERE user_id=? ORDER BY asset_id",(user_id,))]
        return result

    def relevant_memberships(user_id,asset_id):
        return db().execute("""
          WITH RECURSIVE reach(root_id,principal_id) AS (
            SELECT principal_id,principal_id FROM user_memberships WHERE user_id=?
            UNION SELECT r.root_id,m.parent_id FROM reach r JOIN principal_memberships m ON m.member_id=r.principal_id
          )
          SELECT DISTINCT p.id,p.name,p.kind FROM reach r JOIN access_principals p ON p.id=r.root_id
          JOIN role_grants g ON g.principal_id=r.principal_id
          WHERE g.asset_id=? AND g.status='Active' AND g.expires_at>unixepoch() ORDER BY p.name
        """,(user_id,asset_id)).fetchall()

    @app.route("/risks/<int:user_id>/<int:asset_id>/<kind>",methods=["GET","POST"])
    @admin_only
    def investigate_risk(user_id,asset_id,kind):
        if kind not in RISK_TITLES:
            abort(404)
        person=db().execute("SELECT id,name,email FROM users WHERE id=?",(user_id,)).fetchone()
        asset=db().execute("SELECT * FROM assets WHERE id=?",(asset_id,)).fetchone()
        if person is None or asset is None:
            abort(404)
        if request.method=="POST":
            action=request.form.get("action")
            reason=request.form.get("reason","").strip()
            if not 10<=len(reason)<=1000:
                abort(400,"Record an investigation note or remediation reason of 10-1000 characters.")
            with db():
                db().execute("BEGIN IMMEDIATE")
                before=snapshot(user_id,asset_id)
                if action in ("revoke_direct","reduce_direct"):
                    ident=request.form.get("grant_id")
                    grant=db().execute("SELECT * FROM grants WHERE id=? AND user_id=? AND asset_id=? AND status='Active' AND expires_at>unixepoch()",(ident,user_id,asset_id)).fetchone()
                    if grant is None:
                        abort(400,"This direct grant is no longer active for the selected person and object.")
                    if action=="revoke_direct":
                        db().execute("UPDATE grants SET status='Revoked' WHERE id=?",(ident,))
                    else:
                        level=request.form.get("level")
                        if level not in RANK or RANK[level]>=RANK[grant["level"]]:
                            abort(400,"Choose a lower permission level.")
                        db().execute("UPDATE grants SET level=? WHERE id=?",(level,ident))
                    action_label=f"{'Revoked' if action=='revoke_direct' else 'Reduced'} direct grant #{ident}"
                elif action=="remove_membership":
                    ident=request.form.get("principal_id")
                    matches={str(row["id"]):row for row in relevant_memberships(user_id,asset_id)}
                    if ident not in matches:
                        abort(400,"Choose a current membership contributing access to this object.")
                    db().execute("DELETE FROM user_memberships WHERE user_id=? AND principal_id=?",(user_id,ident))
                    action_label="Removed membership in "+matches[ident]["name"]
                elif action in ("verify_individual","verify_activity"):
                    if not before.get("evidence"):
                        abort(400,"Record an assessment before updating its evidence.")
                    if action=="verify_individual":
                        if kind!="shared":
                            abort(400,"Credential verification belongs to a shared-credentials investigation.")
                        db().execute("UPDATE risk_assessments SET shared_credentials=0,evidence=?,recorded_by=?,recorded_at=unixepoch() WHERE user_id=? AND asset_id=?",(reason,actor()["id"],user_id,asset_id))
                        action_label="Recorded verified individual credentials"
                    else:
                        if kind!="dormant":
                            abort(400,"Activity verification belongs to a dormant-access investigation.")
                        db().execute("UPDATE risk_assessments SET last_used_at=unixepoch(),evidence=?,recorded_by=?,recorded_at=unixepoch() WHERE user_id=? AND asset_id=?",(reason,actor()["id"],user_id,asset_id))
                        action_label="Recorded observed database activity"
                elif action=="note":
                    action_label="Investigation note"
                else:
                    abort(400,"Choose a supported investigation action.")
                after=snapshot(user_id,asset_id)
                result="Still open" if any(flag["risk_type"]==kind for flag in risk_flags(after)) else "Resolved"
                ident=db().execute("INSERT INTO risk_actions(user_id,asset_id,risk_type,action,result,reason,before_snapshot,after_snapshot,actor_id) VALUES(?,?,?,?,?,?,?,?,?)",
                    (user_id,asset_id,kind,action_label,result,reason,json.dumps(before),json.dumps(after),actor()["id"])).lastrowid
                log("Risk investigation" if action=="note" else "Risk remediation",
                    f"Risk action #{ident}: {person['email']} / {asset['name']} / {RISK_TITLES[kind]}. {action_label}. {before['level'] or 'No access'} to {after['level'] or 'No access'}. {result}. {reason}",user_id)
                audit_id=db().execute("SELECT last_insert_rowid()").fetchone()[0]
                db().execute("UPDATE risk_actions SET audit_id=? WHERE id=?",(audit_id,ident))
            flash(f"{action_label}. Finding: {result.lower()}.")
            return redirect(url_for("investigate_risk",user_id=user_id,asset_id=asset_id,kind=kind))
        current=snapshot(user_id,asset_id)
        flag=next((flag for flag in risk_flags(current) if flag["risk_type"]==kind),None)
        history=[]
        for row in db().execute("SELECT r.*,a.email actor_email FROM risk_actions r JOIN admins a ON a.id=r.actor_id WHERE user_id=? AND asset_id=? AND risk_type=? ORDER BY r.id DESC",(user_id,asset_id,kind)):
            history.append(dict(row,before=json.loads(row["before_snapshot"]),after=json.loads(row["after_snapshot"])))
        return render_template("investigation.html",page="risk investigation",person=person,asset=asset,kind=kind,
            title=RISK_TITLES[kind],current=current,flag=flag,history=history,memberships=relevant_memberships(user_id,asset_id))
