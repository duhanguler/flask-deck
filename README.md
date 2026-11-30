<p align="center">
  <img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/banner.svg" alt="flask-deck" width="100%" />
</p>

<p align="center">
  <a href="https://flask-deck.vercel.app/admin/"><img src="https://img.shields.io/badge/Live%20Demo-Vercel-0D7A52?style=flat-square&logo=vercel&logoColor=white" alt="Live Demo" /></a>
  <a href="https://pypi.org/project/flask-deck/"><img src="https://img.shields.io/pypi/v/flask-deck?style=flat-square&color=18181b&logo=pypi&logoColor=white" alt="PyPI" /></a>
  <a href="https://github.com/duhanguler/flask-deck/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/duhanguler/flask-deck/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-18181b?style=flat-square&logo=python&logoColor=white" alt="Python 3.10+" />
  <a href="https://github.com/duhanguler/flask-deck/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-18181b?style=flat-square" alt="MIT License" /></a>
</p>

Admin panel and operations console for Flask and SQLAlchemy 2.0. Provides model CRUD, relational search, inline editing, role-based access control, four-eyes approvals, hash-chained audit logs, an OpenAPI 3.1 REST API, and an optional MCP server over plain WSGI with no Node build step or external CDN.

Try it: [Live Demo on Vercel](https://flask-deck.vercel.app/admin/) or locally with `uvx flask-deck demo`.

<p align="center">
  <a href="https://flask-deck.vercel.app/admin/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/dashboard-dark.png" />
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/dashboard-light.png" />
      <img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/dashboard-dark.png" alt="flask-deck dashboard" width="100%" />
    </picture>
  </a>
</p>

<table>
  <tr>
    <td width="50%">
      <strong>Approvals Queue (<code>/_approvals</code>)</strong>
      <img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/v06-approvals-dark.png" alt="Approvals queue" width="100%" />
    </td>
    <td width="50%">
      <strong>Grid, Date Hierarchy &amp; Quick Peek</strong>
      <img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/orders-drawer-dark.png" alt="Orders grid and slide-over drawer" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Forms, Fieldsets &amp; Tabular Inlines</strong>
      <img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/form-widgets-dark.png" alt="Order form with tabular inlines" width="100%" />
    </td>
    <td width="50%">
      <strong>Read-Only SQL Console &amp; SVG Charts</strong>
      <img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/sql-console-dark.png" alt="Read-only SQL console and SVG chart" width="100%" />
    </td>
  </tr>
</table>

<details>
<summary><strong>More views (IAM, Tree, Audit Ledger, Kanban, Schema ERD, RTL)</strong></summary>

<p align="center"><strong>DB-Backed IAM Users &amp; Direct Permissions (<code>/_security/users</code>)</strong></p>
<p align="center"><img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/v06-iam-users-dark.png" alt="IAM users" width="100%" /></p>
<p align="center"><strong>Tree Hierarchy View (<code>?view=tree</code>)</strong></p>
<p align="center"><img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/v06-tree-dark.png" alt="Tree hierarchy view" width="100%" /></p>
<p align="center"><strong>SHA-256 Hash-Chained Audit Ledger (<code>/_audit</code>)</strong></p>
<p align="center"><img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/audit-dark.png" alt="Audit ledger" width="100%" /></p>
<p align="center"><strong>Kanban Board &amp; Schema ERD</strong></p>
<p align="center"><img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/kanban-dark.png" alt="Kanban board" width="100%" /></p>
<p align="center"><img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/schema-erd-dark.png" alt="SQLAlchemy schema ERD" width="100%" /></p>
<p align="center"><strong>Arabic RTL (<code>dir="rtl"</code>) &amp; Per-User Timezone</strong></p>
<p align="center"><img src="https://raw.githubusercontent.com/duhanguler/flask-deck/main/docs/assets/v03-rtl-arabic-dark.png" alt="Arabic RTL view" width="100%" /></p>

</details>

## What it does

- **Django Admin ergonomics on Flask + SQLAlchemy 2.0.** Declarative `ModelView` with `date_hierarchy`, `ListFilter`, facets, tokenized search (`^startswith`, `=exact`, `@fulltext`, multi-hop relational `EXISTS`), `raw_id_fields` lookup modal, `VirtualField`, `Fieldset`, tabular inlines, atomic batch editing, `save_as`, `ModelView.get_urls()`, and startup `ModelViewChecks` (`DECK-E001`..`DECK-E012`). Works with Flask-SQLAlchemy or plain SQLAlchemy 2.0 (`session_factory` + `engine` + multi-bind).
- **Minimal runtime footprint.** Depends only on `flask`, `werkzeug`, `sqlalchemy`, `jinja2`, and `markupsafe`. Core static assets are `18.25 KB` gzip (`10.50 KB` CSS + `7.75 KB` JS; `20.90–28.65 KB` per-route total) with server-rendered SVG charts and QR codes, zero external requests, and a strict per-request nonce CSP (`0 'unsafe-inline'`).
- **IAM, governance, and auditability.** Built-in DB users/groups (`/_security/users`), encrypted TOTP 2FA, WebAuthn Passkeys, OIDC SSO (PKCE `S256`), session registry, four-eyes Maker-Checker approvals (`/_approvals`), `ETag`/`If-Match` optimistic locking, SHA-256 hash-chained audit ledger with diff/revert, and soft-delete trash.
- **Operations tooling, REST API, and MCP.** Read-only SQL console with dialect-aware firewall and SVG charting, streaming CSV/JSON/Excel export and SAVEPOINT dry-run import, background jobs with SSE logs, SSRF-hardened HMAC webhooks, OpenAPI 3.1 REST API (`/_api/v1`), and an opt-in JSON-RPC 2.0 MCP server (`/_mcp`) whose writes route through the approval queue.
- **Multiple views and i18n.** Table, Kanban (`?view=board`), Tree (`?view=tree`), Calendar (`?view=calendar`), and Media Gallery (`?view=gallery`) modes, dark/light themes, per-user timezones, and RTL layout support.

## Quickstart

### 1. Try the demo

Run the local demo with mutations enabled (uses SQLite in a temp directory):

```bash
uvx flask-deck demo
# or
pip install flask-deck && flask-deck demo --open
```

Open `http://127.0.0.1:5055/admin/` (switch between Admin, Support with email masking, and Viewer in the bottom-left menu).

Or open the hosted demo at [flask-deck.vercel.app/admin/](https://flask-deck.vercel.app/admin/) (resets daily at `00:00 Europe/Istanbul` in `FLASK_DECK_DEMO_SAFE_MODE=1`):

| Role | Username | Password | Scope |
| :--- | :--- | :--- | :--- |
| Superadmin | `admin@acme.dev` | `deck-demo-2026` | Full UI, approvals, SQL console, IAM, audit log |
| Support | `support@acme.dev` | `deck-demo-2026` | Masked customer emails, read-only billing |
| Auditor | `viewer@acme.dev` | `deck-demo-2026` | Read-only across models and audit history |

### 2. Install

```bash
pip install flask-deck
```

Optional extras:

```bash
pip install "flask-deck[s3]"          # boto3 for S3 / R2 / MinIO media storage
pip install "flask-deck[babel]"       # Flask-Babel / Babel catalogs
pip install "flask-deck[pydantic]"    # Pydantic v2 form validation adapter
pip install "flask-deck[excel]"       # openpyxl for .xlsx import and export
pip install "flask-deck[webauthn]"    # WebAuthn Passkeys
pip install "flask-deck[sso]"         # authlib for OIDC / OAuth2 SSO
pip install "flask-deck[redis]"       # Redis rate-limit and import preview stores
pip install "flask-deck[enterprise]"  # All optional extras
```

### 3. Minimal integration

```python
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_deck import BasicAuthProvider, BrandConfig, Deck

app = Flask(__name__)
app.config["SECRET_KEY"] = "replace-with-32-byte-random-secret"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///app.db"
db = SQLAlchemy(app)

deck = Deck(
    app,
    db,
    auth=BasicAuthProvider.from_plain_passwords({"admin": "change-me"}),
    title="Acme Ops",
    brand=BrandConfig(accent="cobalt", login_subtitle="Operations Console"),
)
deck.register(Organization, User, Product, Order)
```

For plain SQLAlchemy 2.0 without Flask-SQLAlchemy, pass `session_factory=SessionLocal, engine=engine` (see [examples/pure_sqlalchemy_app.py](https://github.com/duhanguler/flask-deck/blob/main/examples/pure_sqlalchemy_app.py)).

## Configuration Reference

<details>
<summary><strong>Declarative ModelView, Inlines, Batch Edit, REST &amp; MCP</strong></summary>

```python
from types import MappingProxyType
from flask import Response
from flask_deck import (
    CurrencyFormatter,
    Deck,
    EmptyFieldListFilter,
    Fieldset,
    FileFieldConfig,
    InlineModelView,
    LocalFileStorage,
    ModelView,
    RangeListFilter,
    RelatedOnlyFieldListFilter,
    SQLAlchemyAuthProvider,
    VirtualField,
    action,
    display,
)

uploads = LocalFileStorage("./uploads")


class OrderItemInline(InlineModelView):
    model = OrderItem
    columns = ("product_id", "quantity", "unit_price_cents", "line_total", "receipt_key")
    readonly_fields = ("line_total",)
    file_fields = MappingProxyType({"receipt_key": FileFieldConfig(storage=uploads, kind="image")})
    collapsible = True
    min_num = 1
    max_rows = 25

    @display(label="Line Total")
    def line_total(self, obj: OrderItem) -> str:
        return f"${(obj.quantity * obj.unit_price_cents) / 100:,.2f}"

    def validate_rows(self, rows, parent_obj, user) -> dict[str, list[str]]:
        if sum(int(r.get("quantity") or 0) for r in rows) > 500:
            return {"__all__": ["Total line quantity cannot exceed 500 units per order."]}
        return {}


class OrderView(ModelView):
    model = Order
    icon = "shopping-bag"
    category = "Commerce"
    columns = ("order_number", "organization", "customer", "status", "total_cents", "est_margin", "created_at")

    searchable_columns = ("^order_number", "organization.name", "=customer.email", "items.sku")
    list_select_related = ("organization", "customer")
    date_hierarchy = "created_at"
    show_facets = "auto"
    list_filters = (
        RangeListFilter(
            parameter_name="deal_size",
            title="Deal Size",
            column="total_cents",
            bands=(("mid", "$500-$2K", 50000, 200000), ("enterprise", "$2K+", 200000, None)),
        ),
        EmptyFieldListFilter(column="notes", title="Order Notes"),
        RelatedOnlyFieldListFilter(column="organization_id", title="Ordering Org"),
    )

    inline_edit_mode = "batch"
    inline_editable_columns = ("status", "total_cents")
    extra_form_fields = (VirtualField(name="audit_reason", label="Change Reason", required=False),)
    raw_id_fields = ("customer_id",)
    radio_fields = MappingProxyType({"status": "horizontal"})
    save_as = True
    save_on_top = True
    inlines = (OrderItemInline,)
    fieldsets = (
        Fieldset("Order Summary", (("order_number", "status"), ("organization_id", "customer_id"))),
        Fieldset("Billing & Notes", ("total_cents", "notes", "audit_reason"), collapsible=True),
    )
    column_formatters = MappingProxyType({"total_cents": CurrencyFormatter(currency="USD", divisor=100)})

    @display(label="Est. Margin", ordering="total_cents")
    def est_margin(self, obj: Order) -> str:
        return f"${(obj.total_cents * 0.82) / 100:,.2f}"

    def can_edit_record(self, obj: Order, user) -> bool:
        return not (obj.status == "settled" and user and not user.is_superuser)

    def formfield_for_foreignkey(self, field_name, stmt, user, obj=None):
        if field_name == "organization_id":
            return stmt.where(Organization.is_active.is_(True))
        return stmt

    @action("export_manifest", label="Download Order Manifest (CSV)")
    def export_manifest(self, records, form_data, user) -> Response:
        lines = ["order_number,total_cents"] + [f"{r.order_number},{r.total_cents}" for r in records]
        return Response("\n".join(lines), mimetype="text/csv")


auth = SQLAlchemyAuthProvider(engine, strict_password_policy=True)
deck = Deck(
    app,
    db,
    auth=auth,
    site_url="https://app.example.com",
    enable_sql_console=True,
    enable_rest_api=True,       # OpenAPI 3.1.0 at /admin/_api/v1/...
    enable_mcp=True,            # JSON-RPC 2.0 MCP at POST /admin/_mcp
    mcp_require_approval=True,  # Agent writes validate via SAVEPOINT -> /admin/_approvals
)
deck.register(Organization, User, Product, OrderView)
```

</details>

<details>
<summary><strong>Tree/Calendar/Gallery Views, Cursor Pagination, Async Jobs &amp; Webhooks</strong></summary>

```python
from types import MappingProxyType
from flask_deck import CodeWidget, ColorWidget, ModelView, SliderWidget, TagInputWidget, WebhookSink, action

class InfrastructureNodeView(ModelView):
    model = InfrastructureNode
    tree_parent_field = "parent_id"        # ?view=tree
    calendar_date_field = "created_at"     # ?view=calendar
    gallery_image_field = "thumb_key"      # ?view=gallery
    pagination_mode = "cursor"             # HMAC-signed keyset cursor (LIMIT N+1)
    count_mode = "estimated"               # pg_class.reltuples on PostgreSQL
    soft_delete_column = "deleted_at"      # Trash tab, Restore, Force Delete
    approval_required = ("edit", "delete") # Maker-Checker queue
    field_widgets = MappingProxyType({
        "accent_color": ColorWidget(),
        "health_pct": SliderWidget(min_value=0, max_value=100, unit="%"),
        "labels": TagInputWidget(),
        "topology_yaml": CodeWidget(language="yaml", rows=6),
    })

    @action("sync_fleet", label="Sync Fleet Health", async_job=True)
    def sync_fleet(self, records, form_data, user, job_ctx):
        for idx, node in enumerate(records, start=1):
            if job_ctx.is_cancelled():
                return "Sync cancelled."
            job_ctx.set_progress(int(idx * 100 / max(len(records), 1)), f"Synced {node.code}")
        return f"Synced {len(records)} node(s)."

@deck.on("record.updated")
def on_record_updated(event):
    print(f"{event.actor_name} updated {event.model_slug}#{event.record_pk}")

deck.add_webhook(
    WebhookSink(
        url="https://hooks.example.com/admin-events",
        secret="whsec_replace_me",
        events=frozenset({"record.created", "record.deleted", "action.executed"}),
    )
)
```

</details>

<details>
<summary><strong>CLI &amp; Built-In Diagnostics</strong></summary>

```bash
flask --app yourapp deck info
flask --app yourapp deck audit --format text       # text | json | sarif (SARIF 2.1.0)
flask --app yourapp deck createsuperuser           # Interactive or --no-input
flask --app yourapp deck changepassword <username> # Rotate password & revoke sessions
flask --app yourapp deck scaffold                  # Generate ModelView boilerplate from ORM
flask --app yourapp deck mcp                       # Start stdio JSON-RPC 2.0 MCP server
flask --app yourapp deck jobs list                 # Inspect / trigger scheduled jobs
flask-deck demo --open                             # Start local demo
```

`flask deck audit` and `/admin/_diagnostics` check `SECRET_KEY` entropy, session cookie flags, `OpenAuthProvider` usage, `ModelViewChecks`, MFA/encryption settings, REST/MCP/SQL console posture, and unindexed `searchable_columns`.

</details>

<details>
<summary><strong>Vercel Demo Deployment</strong></summary>

The repository includes [app.py](https://github.com/duhanguler/flask-deck/blob/main/app.py) and [vercel.json](https://github.com/duhanguler/flask-deck/blob/main/vercel.json) for deploying the demo on Vercel. `FLASK_DECK_DEMO_SAFE_MODE=1` keeps all panels inspectable while rejecting mutating requests with HTTP `403`. Daily reset runs via `POST /api/cron/reset-demo` (`Authorization: Bearer $CRON_SECRET`).

Optional env vars: `CRON_SECRET`, `DATABASE_URL` / `FLASK_DECK_DEMO_DB_URI`, `FLASK_DECK_SECRET_KEY`, `FLASK_DECK_DEMO_PROFILE` (`showcase` | `standard`), `FLASK_DECK_DEMO_SAFE_MODE` (`1` | `0`), `FLASK_DECK_AUTO_DAILY_RESET` (`1` | `0`), `FLASK_DECK_RESET_TIMEZONE` (`Europe/Istanbul`).

</details>

## Benchmarks

Python 3.13 + SQLAlchemy 2.x + SQLite via `uv run python benchmarks/bench_deck.py`:

| Workload | Result | Mechanism |
| :--- | :--- | :--- |
| Frontend asset payload | `18.25 KB` core gz (`20.90–28.65 KB` route total) | Split vanilla ES6 (`deck.js` + route modules), SSR SVG, SHA-256 cache busting |
| Offset list (50 / 2,000 rows + FK + 4 tabs) | `6.54 ms` p50, `4` SQL queries | Auto `joinedload`/`selectinload`, single-pass `CASE` tab counts, `defer()` blobs |
| Keyset cursor list (50 / 2,000 rows, `count=none`) | `5.87 ms` p50, `3` SQL queries | HMAC opaque cursor (`LIMIT N+1`), skips `OFFSET` and `COUNT(*)` |
| Enriched list (`date_hierarchy` + filters + facets) | `7.90 ms` p50, `6` SQL queries | SARGable date range predicate + shared conditional facets |
| Cascade delete impact (parent + 80 children) | `1.64 ms`, `2` SQL queries | O(tables) BFS over mapper registry with SQL `COUNT(*)` and `LIMIT 5` samples |
| Streaming CSV export (2,000 rows) | `67.5 ms` (`29,625 rows/s`), `2,894 KiB` peak | `yield_per(500)` generator streaming with CSV formula neutralization |
| Dry-run savepoint import (1,000 rows) | `297.3 ms`, `0` persisted rows | Chunked `IN (...)` preload + `SAVEPOINT` validation + unconditional rollback |

## Limitations

- **WSGI and SQLAlchemy 2.0 only.** Targets synchronous Flask + SQLAlchemy 2.0+. For async FastAPI/Starlette apps, consider `sqladmin`; for Django, use Django Admin.
- **SQLite vs PostgreSQL features.** Full-text search (`__fts`), `JSONB`/`ARRAY` filters, and O(1) `pg_class.reltuples` counts require PostgreSQL.
- **Smaller third-party plugin ecosystem.** `flask-admin` has a decade of community extensions (MongoEngine, Peewee, etc.); `flask-deck` focuses strictly on SQLAlchemy 2.0. See the migration guide in [docs/migration-from-flask-admin.md](https://github.com/duhanguler/flask-deck/blob/main/docs/migration-from-flask-admin.md).
- **Default in-memory stores.** Rate limiting, audit, and background jobs default to single-process stores unless configured with SQLAlchemy or Redis backends for multi-worker deployments.

## Development

CI ([.github/workflows/ci.yml](https://github.com/duhanguler/flask-deck/blob/main/.github/workflows/ci.yml)) runs `ruff`, `mypy`, `pytest` (`>=90%` branch coverage, Python 3.10–3.13, SQLAlchemy 2.0 & 2.1, `-W error::ResourceWarning`), PostgreSQL 16 + Redis 7 integration tests, and Playwright Chromium E2E tests (verifying zero external requests and zero CSP violations).

```bash
git clone https://github.com/duhanguler/flask-deck.git
cd flask-deck
uv sync --extra dev
make check

# Optional: PostgreSQL 16 + Redis 7 integration and Chromium E2E suites
uv sync --extra dev --extra integration --extra e2e
uv run playwright install chromium
make test-integration   # requires FLASK_DECK_TEST_PG_URL & FLASK_DECK_TEST_REDIS_URL
make test-e2e
```

## Security & License

- Security policy and full control matrix: [SECURITY.md](https://github.com/duhanguler/flask-deck/blob/main/SECURITY.md)
- Migrating from `flask-admin`: [docs/migration-from-flask-admin.md](https://github.com/duhanguler/flask-deck/blob/main/docs/migration-from-flask-admin.md)
- Contributing: [CONTRIBUTING.md](https://github.com/duhanguler/flask-deck/blob/main/CONTRIBUTING.md)
- License: [MIT](https://github.com/duhanguler/flask-deck/blob/main/LICENSE)
