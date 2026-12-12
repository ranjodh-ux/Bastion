"""Role/group management. The schema resolves recursive membership and active access."""
import sqlite3
from flask import abort, flash, redirect, render_template, request, url_for

def install_roles(app, db, actor, admin_only, log, levels, durations):
    def entity(table, ident):
        # Table names are supplied only by the route implementation.
        row = db().execute(f"SELECT * FROM {table} WHERE id=?", (ident,)).fetchone()
        if row is None:
            abort(400, "Choose an existing account, role, group or object.")
        return row

    @app.route("/roles", methods=["GET", "POST"])
    @admin_only
    def roles_groups():
        if request.method == "POST":
            action = request.form.get("action")
            reason = request.form.get("reason", "").strip()
            if not 3 <= len(reason) <= 500:
                abort(400, "Record a reason between 3 and 500 characters.")
            try:
                with db():
                    db().execute("BEGIN IMMEDIATE")
                    if action == "create":
                        name = request.form.get("name", "").strip()
                        kind = request.form.get("kind")
                        if not 1 <= len(name) <= 80 or kind not in ("Role", "Group"):
                            abort(400, "Enter a name up to 80 characters and select Role or Group.")
                        db().execute("INSERT INTO access_principals(name,kind,description) VALUES(?,?,?)", (name,kind,reason))
                        log("Role or group created", f"{kind} {name}: {reason}")
                    elif action in ("join_user","remove_user"):
                        user=entity("users",request.form.get("user_id"))
                        principal=entity("access_principals",request.form.get("principal_id"))
                        if action=="join_user":
                            changed=db().execute("INSERT OR IGNORE INTO user_memberships VALUES(?,?)",(user["id"],principal["id"])).rowcount
                        else:
                            changed=db().execute("DELETE FROM user_memberships WHERE user_id=? AND principal_id=?",(user["id"],principal["id"])).rowcount
                        if changed:
                            log("Membership added" if action=="join_user" else "Membership removed",
                                f"{user['email']} / {principal['name']}. {reason}",user["id"])
                    elif action in ("nest","unnest"):
                        member=entity("access_principals",request.form.get("member_id"))
                        parent=entity("access_principals",request.form.get("parent_id"))
                        if action=="nest":
                            changed=db().execute("INSERT OR IGNORE INTO principal_memberships VALUES(?,?)",(member["id"],parent["id"])).rowcount
                        else:
                            changed=db().execute("DELETE FROM principal_memberships WHERE member_id=? AND parent_id=?",(member["id"],parent["id"])).rowcount
                        if changed:
                            log("Nested membership added" if action=="nest" else "Nested membership removed",
                                f"{member['name']} inherits permissions from {parent['name']}. {reason}")
                    elif action=="grant":
                        principal=entity("access_principals",request.form.get("principal_id"))
                        asset=entity("assets",request.form.get("asset_id"))
                        level=request.form.get("level")
                        try:
                            minutes=int(request.form.get("minutes",""))
                        except ValueError:
                            abort(400,"Choose an access duration.")
                        if level not in levels or minutes not in durations:
                            abort(400,"Choose a supported level and duration.")
                        ident=db().execute("INSERT INTO role_grants(principal_id,asset_id,level,expires_at,granted_by,reason) VALUES(?,?,?,unixepoch()+?,?,?)",
                                           (principal["id"],asset["id"],level,minutes*60,actor()["id"],reason)).lastrowid
                        log("Role access granted",f"Role grant #{ident}: {principal['name']} / {asset['name']} / {level}, {minutes} minutes. {reason}")
                    elif action=="revoke":
                        row=entity("role_grants",request.form.get("grant_id"))
                        changed=db().execute("UPDATE role_grants SET status='Revoked' WHERE id=? AND status='Active' AND expires_at>unixepoch()",(row["id"],)).rowcount
                        if changed:
                            log("Role access revoked",f"Role grant #{row['id']} revoked. {reason}")
                    else:
                        abort(400,"Choose a supported role management action.")
            except sqlite3.IntegrityError as error:
                message="That name is already in use."
                if "cycle" in str(error) or "CHECK" in str(error):
                    message="This membership would form a cycle. Choose a different parent."
                abort(400,message)
            flash("Role and membership changes saved. Effective access has been recalculated.")
            return redirect(url_for("roles_groups"))

        principals=db().execute("SELECT * FROM access_principals ORDER BY kind,name").fetchall()
        users=db().execute("SELECT id,name,email FROM users ORDER BY name").fetchall()
        memberships=db().execute("SELECT u.id user_id,u.name,u.email,p.id principal_id,p.name principal_name,p.kind FROM user_memberships m JOIN users u ON u.id=m.user_id JOIN access_principals p ON p.id=m.principal_id ORDER BY u.name,p.name").fetchall()
        nested=db().execute("SELECT m.member_id,m.parent_id,c.name member_name,p.name parent_name FROM principal_memberships m JOIN access_principals c ON c.id=m.member_id JOIN access_principals p ON p.id=m.parent_id ORDER BY c.name,p.name").fetchall()
        grants=db().execute("SELECT g.*,p.name principal_name,a.name asset_name FROM role_grants g JOIN access_principals p ON p.id=g.principal_id JOIN assets a ON a.id=g.asset_id ORDER BY g.id DESC").fetchall()
        return render_template("roles.html",page="roles and groups",principals=principals,users=users,memberships=memberships,nested=nested,grants=grants,assets=db().execute("SELECT * FROM assets ORDER BY id").fetchall())
