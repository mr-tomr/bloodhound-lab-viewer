# AD Findings Viewer

### 🔗 [Open the live tool](https://mr-tomr.github.io/bloodhound-lab-viewer/)

A single-file, client-side viewer for **RustHound-CE / SharpHound** BloodHound-CE JSON collections. Drop the unzipped
`*.json` files and it surfaces attack-path findings — DCSync, kerberoasting, AS-REP, dangerous ACLs, Kerberos
delegation, ADCS enrolment, lateral-movement rights, and shortest paths to Tier Zero — without opening BloodHound.

No build step, no dependencies, no server. One HTML file with inline CSS/JS that runs entirely in the browser; the
collection never leaves your machine, so it works air-gapped.

> **Heads up:** clicking `index.html` in the GitHub file browser shows source, not the page. Use the live link above or
> download the file and open it locally. Unzip your `.zip` collection first.

## What it checks

Ordered by the usual AD triage: know the target → path → creds → control → move → dump.

- Domain Admins / Enterprise Admins membership, shortest paths (from Domain Users and from anyone) to Tier Zero
- Principals with DCSync rights (GetChanges + GetChangesAll, or GenericAll / AllExtendedRights on the domain)
- Kerberoastable, AS-REP roastable, and WriteSPN (targeted kerberoast) accounts
- Dangerous ACLs over Tier Zero, Shadow Credentials (AddKeyCredentialLink), ForceChangePassword, WriteDacl/Owns, AddMember
- GenericAll over computers (host takeover) and over custom groups (self-add) — the pivot that empty-member groups create
- Unconstrained / constrained (AllowedToDelegate) / RBCD (AllowedToAct) delegation
- AdminTo, PSRemote, RDP, DCOM, LAPS/GMSA read, and active sessions
- Domain-policy deviations from a hardened baseline (no lockout, short/ no-complexity passwords, MAQ)
- Writes over AdminSDHolder-protected objects beyond the DA/EA/Administrators triple (hand-granted, survived the reset) and direct grants from non-admin principals
- ESC1 enrolment rights, empty/never-expiring passwords, SID history

Filters: free-text search, include inherited ACEs, include built-in well-known groups. Every category has a **Mute** button — the lab will always have *expected* differences (deliberately bad ACLs, Backup Admins), so mute those and keep only the genuinely abused findings: that is what makes it actionable. Clear the muted set to re-see everything.

## Using it inside BloodHound CE instead

Every check has a Cypher equivalent in [BLOODHOUND-QUERIES.md](BLOODHOUND-QUERIES.md) for pasting into the BloodHound CE Explore search — use those when you have a GUI/instance and want to walk the graph directly.

## Collection health warnings

After loading, a thin collection is called out: no local-group/LocalAdmin data, no sessions, or no ADCS/CA objects. Those findings stay empty until you re-collect with `-c All` and the CA data — the page will not silently pretend they're clean. ADCS is gated: the ESC1 check only appears when cert-template / CA nodes were actually collected (and is labelled a coarse candidate match).

## Limits (read this)

- Policy comparison uses a small hardened-default table (lockout≥10, minlen≥14, complexity on), **not** a live baseline. Export a golden DC and diff if you need per-object precision.
- A **triage** tool, not BloodHound. No server-side ADCS post-processing beyond raw template flags, no Azure, no path
  ranking. Tier Zero is a default well-known-group set (plus any `highvalue` flag already in the data) — retag by editing
  the data if needed.
- Sessions, LAPS, RDP/PS/DCOM and `Enroll` edges only appear if the collector actually gathered them (SMB/RPC phases);
  `DCOnly` / `LdapOnly` collections will be thin.
- It derives graph edges from ACE `RightName`s + relationship arrays. Verify a path manually before trusting it.

## How it builds edges

ACE `RightName` → edge (GenericAll, WriteDacl, Owns, ForceChangePassword, AddMember, AddKeyCredentialLink, WriteSPN,
AllExtendedRights, GetChanges/GetChangesAll → DCSync…), plus `Members`, `AllowedToDelegate`, `AllowedToAct`, `SPNTargets`,
`ChildObjects`, `HasSIDHistory`. Shortest paths are BFS over the traversable transit edges, lab-sized so it stays instant.

## Hosting

Deployed from `main` / root via GitHub Pages; the repo Website link points at the live URL. For a fork: **Settings → Pages
→ Deploy from a branch → `main` → `/ (root)`**.

## License

MIT — see [LICENSE](LICENSE).
