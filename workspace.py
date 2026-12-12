"""Permission workflows for the local governance prototype."""
from datetime import datetime, timezone
from functools import wraps
import time
from engine_policy import engine_context
from investigation import install_investigation
from insights import install_insights, membership_paths
from roles import install_roles
from flask import abort, flash, redirect, render_template, request, session, url_for
from werkzeug.security import generate_password_hash

LEVELS = {
    "Read": "View rows (SELECT)",
    "Write": "View, insert, update and delete rows",
    "Manage": "Read and write rows, plus change table structure",
}
DURATIONS = {15: "15 minutes", 60: "1 hour", 240: "4 hours", 1440: "24 hours"}

def install_workspace(app, db, actor, require_login):
    def admin_only(view):
        @wraps(view)
        @require_login
        def wrapped(*args, **kwargs):
            if actor()["role"] != "admin":
                abort(403)
            return view(*args, **kwargs)
        return wrapped

    def log(event, detail, user_id=None, who=None, happened=None):
        db().execute("INSERT INTO audit_events(actor,user_id,event,detail,happened) VALUES(?,?,?,?,?)",
                     (who or actor()["email"], user_id, event, detail, happened or int(time.time())))

    @app.before_request
    def expire_grants():
        with db():
            expired = db().execute("SELECT id,user_id,expires_at FROM grants WHERE status='Active' AND expires_at<=unixepoch()").fetchall()
            for row in expired:
                changed = db().execute("UPDATE grants SET status='Expired' WHERE id=? AND status='Active'", (row["id"],)).rowcount
                if changed:
                    log("Access expired", f"Grant #{row['id']} reached its deadline.", row["user_id"], "System", row["expires_at"])

    @app.before_request
    def expire_role_grants():
        with db():
            for row in db().execute("SELECT id,expires_at FROM role_grants WHERE status='Active' AND expires_at<=unixepoch()").fetchall():
                if db().execute("UPDATE role_grants SET status='Expired' WHERE id=? AND status='Active'",(row["id"],)).rowcount:
                    log("Role access expired",f"Role grant #{row['id']} reached its deadline.",who="System",happened=row["expires_at"])

    @app.context_processor
    def workspace_context():
        return dict(actor=actor(), levels=LEVELS, durations=DURATIONS, engine_context=engine_context)

    @app.template_filter("utc")
    def utc(value):
        if isinstance(value, int):
            return datetime.fromtimestamp(value, timezone.utc).strftime("%d %b %Y, %H:%M UTC")
        return str(value) + " UTC"

    def render(page, **kwargs):
        return render_template("workspace.html", page=page, **kwargs)

    @app.errorhandler(403)
    def forbidden(error):
        return render("error", title="This action needs an administrator", message="Sign in with an admin account to manage approvals and grants."), 403

    @app.errorhandler(400)
    def bad_request(error):
        return render("error", title="Check your submission", message=error.description), 400

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if not db().execute("SELECT 1 FROM admins").fetchone():
            return redirect(url_for("setup"))
        error = None
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if not 1 <= len(name) <= 80 or len(email)>254 or email.count("@")!=1 or not all(email.split("@")) or any(c.isspace() for c in email):
                error = "Enter your name and a valid email address."
            elif not 12 <= len(password) <= 128 or password != request.form.get("confirm_password"):
                error = "Use 12-128 characters and enter the same password twice."
            else:
                hashed = generate_password_hash(password, method="scrypt:131072:8:1")
                with db():
                    db().execute("BEGIN IMMEDIATE")
                    exists = db().execute("SELECT email FROM admins WHERE email=? UNION ALL SELECT email FROM users WHERE email=?", (email,email)).fetchone()
                    if exists:
                        error = "An account already uses this email. Sign in instead."
                    else:
                        user_id = db().execute("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)", (name,email,hashed)).lastrowid
                        log("User registered", name + " created a requester account.", user_id, email)
                if not error:
                    flash("Account created. Sign in to request access.")
                    return redirect(url_for("login"))
        return render("register", error=error)

    @app.get("/account")
    def account_access():
        return render("account")

    @app.get("/workspace")
    @require_login
    def dashboard():
        user = actor()
        condition = "" if user["role"]=="admin" else " WHERE user_id=?"
        args = () if user["role"]=="admin" else (user["id"],)
        active = db().execute("SELECT COUNT(*) FROM effective_permissions"+condition,args).fetchone()[0]
        pending = db().execute("SELECT COUNT(*) FROM access_requests"+condition+(" AND" if condition else " WHERE")+" status='Pending'",args).fetchone()[0]
        events = db().execute("SELECT * FROM audit_events"+condition+" ORDER BY happened DESC,id DESC LIMIT 6",args).fetchall()
        return render("dashboard", active=active, pending=pending, events=events)

    @app.route("/admin", methods=["GET", "POST"])
    @admin_only
    def admin_management():
        if request.method=="POST":
            email=request.form.get("email","").strip().lower()
            password=request.form.get("password","")
            if email.count("@")!=1 or not all(email.split("@")) or any(c.isspace() for c in email) or len(email)>254 or not 12<=len(password)<=128:
                abort(400,"Enter a valid email and a password of 12-128 characters.")
            hashed=generate_password_hash(password,method="scrypt:131072:8:1")
            with db():
                db().execute("BEGIN IMMEDIATE")
                if db().execute("SELECT email FROM admins WHERE email=? UNION ALL SELECT email FROM users WHERE email=?",(email,email)).fetchone():
                    abort(400,"This email already belongs to an account.")
                db().execute("INSERT INTO admins(email,password_hash) VALUES(?,?)",(email,hashed))
                log("Administrator added",email+" received an admin account.")
            flash("Administrator added.")
            return redirect(url_for("admin_management"))
        return render("admin", admins=db().execute("SELECT email,created_at,last_login_at FROM admins ORDER BY id").fetchall(),
                      users=db().execute("SELECT * FROM users ORDER BY id").fetchall())


    @app.post("/admin/objects")
    @admin_only
    def register_object():
        name=request.form.get("name","").strip()
        engine=request.form.get("engine")
        description=request.form.get("description","").strip()
        if not 1<=len(name)<=120 or engine not in ("PostgreSQL","SQL Server","MySQL") or not 3<=len(description)<=500:
            abort(400,"Enter an object name, supported engine and description of 3-500 characters.")
        with db():
            db().execute("BEGIN IMMEDIATE")
            if db().execute("SELECT 1 FROM assets WHERE name=?",(name,)).fetchone():
                abort(400,"An object with this name is already registered.")
            db().execute("INSERT INTO assets(name,engine,description) VALUES(?,?,?)",(name,engine,description))
            log("Database object registered",f"{name} / {engine}. {description}")
        flash("Database object registered.")
        return redirect(url_for("admin_management"))

    @app.route("/requests", methods=["GET","POST"])
    @require_login
    def permission_requests():
        current=actor()
        if request.method=="POST":
            if current["role"]!="user":
                abort(403)
            asset,level,minutes=validate_scope()
            reason=request.form.get("reason","").strip()
            if not 10<=len(reason)<=500:
                abort(400,"Give a business reason between 10 and 500 characters.")
            with db():
                ident=db().execute("INSERT INTO access_requests(user_id,asset_id,level,minutes,reason) VALUES(?,?,?,?,?)",
                                   (current["id"],asset,level,minutes,reason)).lastrowid
                log("Access requested",f"Request #{ident}: {level} on {asset_name(asset)} for {minutes} minutes. {reason}",current["id"])
            flash("Request submitted for administrator approval.")
            return redirect(url_for("permission_requests"))
        condition="" if current["role"]=="admin" else " WHERE r.user_id=?"
        args=() if current["role"]=="admin" else (current["id"],)
        rows=db().execute("SELECT r.*,u.name,a.name asset_name,g.status grant_status,g.expires_at FROM access_requests r JOIN users u ON u.id=r.user_id JOIN assets a ON a.id=r.asset_id LEFT JOIN grants g ON g.request_id=r.id"+condition+" ORDER BY r.id DESC",args).fetchall()
        return render("requests",requests=rows,assets=assets())

    def assets():
        return db().execute("SELECT * FROM assets ORDER BY id").fetchall()

    def asset_name(ident):
        return db().execute("SELECT name FROM assets WHERE id=?",(ident,)).fetchone()[0]

    def validate_scope():
        try:
            asset=int(request.form.get("asset_id",""))
            minutes=int(request.form.get("minutes",""))
        except ValueError:
            abort(400,"Choose a database object and duration.")
        level=request.form.get("level")
        if level not in LEVELS or minutes not in DURATIONS or not db().execute("SELECT 1 FROM assets WHERE id=?",(asset,)).fetchone():
            abort(400,"Choose a supported object, permission level and duration.")
        return asset,level,minutes

    @app.get("/approvals")
    @admin_only
    def approvals():
        rows=db().execute("SELECT r.*,u.name,u.email,a.name asset_name,a.engine FROM access_requests r JOIN users u ON u.id=r.user_id JOIN assets a ON a.id=r.asset_id WHERE r.status='Pending' ORDER BY r.id").fetchall()
        return render("approvals",requests=rows)

    @app.post("/approvals/<int:ident>")
    @admin_only
    def decide(ident):
        decision=request.form.get("decision")
        note=request.form.get("note","").strip()
        if decision not in ("Approved","Denied") or not 3<=len(note)<=500:
            abort(400,"Choose a decision and include a review note of 3-500 characters.")
        with db():
            db().execute("BEGIN IMMEDIATE")
            row=db().execute("SELECT * FROM access_requests WHERE id=?",(ident,)).fetchone()
            if row is None:
                abort(404)
            if row["status"]!="Pending":
                flash("This request has already been reviewed.")
                return redirect(url_for("approvals"))
            db().execute("UPDATE access_requests SET status=?,reviewer_id=?,decision_reason=? WHERE id=?",(decision,actor()["id"],note,ident))
            if decision=="Approved":
                db().execute("INSERT INTO grants(user_id,asset_id,level,expires_at,request_id,granted_by) VALUES(?,?,?,unixepoch()+?, ?,?)",
                             (row["user_id"],row["asset_id"],row["level"],row["minutes"]*60,ident,actor()["id"]))
            log("Request "+decision.lower(),f"Request #{ident}: {row['level']} on {asset_name(row['asset_id'])}. {note}",row["user_id"])
        flash("Request "+decision.lower()+".")
        return redirect(url_for("approvals"))

    @app.route("/permissions",methods=["GET","POST"])
    @require_login
    def permissions():
        current=actor()
        if request.method=="POST":
            if current["role"]!="admin":
                abort(403)
            asset,level,minutes=validate_scope()
            user=request.form.get("user_id")
            reason=request.form.get("reason","").strip()
            if not db().execute("SELECT 1 FROM users WHERE id=?",(user,)).fetchone() or not 3<=len(reason)<=500:
                abort(400,"Choose a registered user and include a reason of 3-500 characters.")
            with db():
                ident=db().execute("INSERT INTO grants(user_id,asset_id,level,expires_at,granted_by) VALUES(?,?,?,unixepoch()+?,?)",(user,asset,level,minutes*60,current["id"])).lastrowid
                log("Access granted",f"Grant #{ident}: {level} on {asset_name(asset)} for {minutes} minutes. {reason}",user)
            flash("Timed access granted.")
            return redirect(url_for("permissions"))
        condition="" if current["role"]=="admin" else " WHERE g.user_id=?"
        args=() if current["role"]=="admin" else (current["id"],)
        rows=db().execute("SELECT g.*,u.name,u.email,a.name asset_name,a.engine FROM grants g JOIN users u ON u.id=g.user_id JOIN assets a ON a.id=g.asset_id"+condition+" ORDER BY g.id DESC",args).fetchall()
        return render("permissions", grants=rows, assets=assets(), users=db().execute("SELECT * FROM users ORDER BY name").fetchall(), now=int(time.time()))

    @app.post("/permissions/<int:ident>/revoke")
    @admin_only
    def revoke(ident):
        reason=request.form.get("reason","").strip()
        if not 3<=len(reason)<=500:
            abort(400,"Include a revocation reason of 3-500 characters.")
        with db():
            db().execute("BEGIN IMMEDIATE")
            row=db().execute("SELECT * FROM grants WHERE id=?",(ident,)).fetchone()
            if row is None:
                abort(404)
            changed=db().execute("UPDATE grants SET status='Revoked' WHERE id=? AND status='Active' AND expires_at>unixepoch()",(ident,)).rowcount
            if changed:
                log("Access revoked",f"Grant #{ident}: {row['level']} on {asset_name(row['asset_id'])}. {reason}",row["user_id"])
        flash("Selected grant revoked. Check Access explorer for any remaining access." if changed else "This grant has already ended.")
        return redirect(url_for("permissions"))


    @app.get("/explorer")
    @require_login
    def access_explorer():
        current = actor()
        mode = request.args.get("by", "person")
        if mode not in ("person", "object"):
            abort(400, "Choose the person or database-object view.")

        people_sql = "SELECT id,name,email FROM users"
        people_args = ()
        access_filter = ""
        access_args = ()
        if current["role"] != "admin":
            people_sql += " WHERE id=?"
            people_args = (current["id"],)
            access_filter = " WHERE g.user_id=?"
            access_args = (current["id"],)
        people = db().execute(people_sql + " ORDER BY name,email", people_args).fetchall()
        objects = assets()
        entries = people if mode == "person" else objects
        raw_id = request.args.get("id")
        try:
            selected_id = int(raw_id) if raw_id is not None else (entries[0]["id"] if entries else None)
        except ValueError:
            abort(400, "Choose a valid person or database object.")
        if mode == "person" and current["role"] != "admin" and selected_id != current["id"]:
            abort(403)
        selected = next((entry for entry in entries if entry["id"] == selected_id), None)
        if selected is None and raw_id is not None:
            abort(404)

        rows = db().execute(
            "SELECT g.*,u.name person_name,u.email,a.name asset_name,a.engine,a.description,"
            "ad.email granted_by_email FROM access_sources g "
            "JOIN users u ON u.id=g.user_id JOIN assets a ON a.id=g.asset_id "
            "JOIN admins ad ON ad.id=g.granted_by" + access_filter +
            " ORDER BY u.name,a.name,g.expires_at,g.id", access_args
        ).fetchall()
        path_cache = {}
        sources = []
        for source in rows:
            source = dict(source)
            source["paths"] = []
            if source["source_kind"] == "Inherited":
                key = (source["user_id"], source["principal_id"])
                if key not in path_cache:
                    path_cache[key] = membership_paths(db, *key)
                source["paths"] = path_cache[key]
            sources.append(source)
        rows = sources
        directory_counts = {}
        for row in rows:
            key = row["user_id"] if mode == "person" else row["asset_id"]
            counterpart = row["asset_id"] if mode == "person" else row["user_id"]
            directory_counts.setdefault(key, set()).add(counterpart)

        target_column = "user_id" if mode == "person" else "asset_id"
        other_column = "asset_id" if mode == "person" else "user_id"
        grouped = {}
        for row in rows:
            if row[target_column] != selected_id:
                continue
            key = row[other_column]
            if key not in grouped:
                grouped[key] = {
                    "id": key,
                    "label": row["asset_name"] if mode == "person" else row["person_name"],
                    "subtitle": row["engine"] if mode == "person" else row["email"],
                    "level": row["level"],
                    "expires_at": row["expires_at"],
                    "grants": [],
                }
            group = grouped[key]
            group["grants"].append(row)

        effective_rows = db().execute("SELECT * FROM effective_permissions" + (" WHERE user_id=?" if current["role"]!="admin" else ""), access_args).fetchall()
        for effective in effective_rows:
            if effective[target_column] == selected_id and effective[other_column] in grouped:
                group=grouped[effective[other_column]]
                group["level"]=effective["level"]
                group["expires_at"]=effective["next_expiry"]
        groups = list(grouped.values())
        return render_template(
            "explorer.html", page="access explorer", mode=mode, selected=selected,
            selected_id=selected_id, entries=entries, groups=groups,
            directory_counts=directory_counts,
            grant_count=sum(len(group["grants"]) for group in groups),
            now=int(time.time())
        )

    @app.get("/audit")
    @require_login
    def audit():
        condition="" if actor()["role"]=="admin" else " WHERE user_id=?"
        args=() if actor()["role"]=="admin" else (actor()["id"],)
        return render("audit", events=db().execute("SELECT * FROM audit_events"+condition+" ORDER BY happened DESC,id DESC",args).fetchall())

    install_roles(app, db, actor, admin_only, log, LEVELS, DURATIONS)

    install_insights(app, db, actor, admin_only, log)

    install_investigation(app, db, actor, admin_only, log)
