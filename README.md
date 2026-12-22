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
- Unconstrained / constrained (AllowedToDelegate) / RBCD (AllowedToAct) delegation
- AdminTo, PSRemote, RDP, DCOM, LAPS/GMSA read, and active sessions
- ESC1 enrolment rights, empty/never-expiring passwords, SID history

Filters: free-text search, include inherited ACEs, include built-in well-known groups.

## Limits (read this)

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
