# BloodHound CE queries for the findings in this tool

These are the **Cypher** equivalents of what the web viewer surfaces, for when you want to explore the same things in the
BloodHound CE *Explore* search instead of (or as well as) the tool. Paste into the search box; save the useful ones.

They are ordered the same way the viewer orders findings: know the target → path → creds → control → move → dump.

Notes:
- BH CE edge/field names are used verbatim (`MemberOf`, `AdminTo`, `GenericAll`, `GetChanges`, `GetChangesAll`,
  `AllowedToDelegate`, `AllowedToAct`, `AddKeyCredentialLink`, `ManageCA`, `Enroll`, `hasspn`, `dontreqpreauth`,
  `unconstraineddelegation`, `admincount`, `sensitive`). If your BH build renamed any, adjust.
- `-512` Domain Admins, `-519` Enterprise Admins, `-544` Administrators, `-525` Protected Users, `-513` Domain Users.
- "Tier Zero" is a default set here (well-known groups + `highvalue`); retag for accuracy.

## Know the target

```cypher
// Domain Admins members (nested)
MATCH p=(t:Group)<-[:MemberOf*1..]-(a:User or a:Computer)
WHERE t.objectid ENDS WITH '-512'
RETURN p LIMIT 1000
```

```cypher
// Enterprise Admins members
MATCH p=(t:Group)<-[:MemberOf*1..]-(a)
WHERE t.objectid ENDS WITH '-519'
RETURN p LIMIT 1000
```

## Shortest paths (primary surface)

```cypher
// from Domain Users to Tier Zero
MATCH p=shortestPath((s:Group)-[:GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns|AllExtendedRights|AddKeyCredentialLink|ForceChangePassword|AddMember|AddSelf|WriteSPN|AllowedToDelegate|AllowedToAct|MemberOf|AdminTo|CanPSRemote|CanRDP|ExecuteDCOM|HasSIDHistory|GetChanges|GetChangesAll*1..]->(t:Base))
WHERE s.objectid ENDS WITH '-513' AND (t:Group OR t:User OR t:Computer) AND (t.objectid ENDS WITH '-512' OR t.objectid ENDS WITH '-519' OR t.objectid ENDS WITH '-544' OR t.highvalue)
RETURN p LIMIT 200
```

## Credentials

```cypher
// DCSync: GetChanges + GetChangesAll on the domain (or GenericAll / AllExtendedRights)
MATCH (n:Base)-[r:GetChanges|GetChangesAll|GenericAll|AllExtendedRights|DCSync]->(d:Domain)
WITH n, collect(distinct type(r)) AS rights
WHERE ('GetChanges' IN rights AND 'GetChangesAll' IN rights) OR 'GenericAll' IN rights OR 'AllExtendedRights' IN rights OR 'DCSync' IN rights
RETURN n, rights
```

```cypher
// Kerberoastable users
MATCH (u:User)
WHERE u.hasspn = true AND u.enabled = true
  AND NOT u.objectid ENDS WITH '-502'
  AND NOT coalesce(u.gmsa,false) AND NOT coalesce(u.msa,false)
RETURN u
```

```cypher
// AS-REP roastable users
MATCH (u:User) WHERE u.dontreqpreauth = true AND u.enabled = true RETURN u
```

```cypher
// WriteSPN → targeted kerberoast (set an SPN, then roast)
MATCH p=(:Base)-[:WriteSPN]->(u:User) RETURN p LIMIT 1000
```

## Control over objects (ACL gold)

```cypher
// Dangerous rights over Tier Zero objects (non-Tier-Zero grantor)
MATCH p=(s:Base)-[:GenericAll|WriteDacl|Owns|ForceChangePassword|AllExtendedRights|AddMember|AddKeyCredentialLink|AddAllowedToAct]->(t:Base)
WHERE (t.objectid ENDS WITH '-512' OR t.objectid ENDS WITH '-519' OR t.objectid ENDS WITH '-544' OR t.highvalue)
  AND NOT (s.objectid ENDS WITH '-512' OR s.objectid ENDS WITH '-519' OR s.objectid ENDS WITH '-544')
RETURN p LIMIT 1000
```

```cypher
// Full host takeover (GenericAll over computers)
MATCH p=(s:Base)-[:GenericAll]->(c:Computer) RETURN p LIMIT 1000
```

```cypher
// GenericAll over custom groups (add yourself)
MATCH p=(s:Base)-[:GenericAll]->(g:Group)
WHERE NOT g.objectid ENDS WITH '-513' AND NOT g.objectid ENDS WITH '-515' AND NOT g.objectid ENDS WITH '-545'
RETURN p LIMIT 1000
```

```cypher
// Shadow Credentials
MATCH p=(:Base)-[:AddKeyCredentialLink]->(:Base) RETURN p LIMIT 1000
```

```cypher
// Password reset without old password
MATCH p=(:Base)-[:ForceChangePassword|AllExtendedRights]->(u:User) RETURN p LIMIT 1000
```

```cypher
// WriteDacl / Owns → grant self All
MATCH p=(:Base)-[:WriteDacl|Owns]->(:Base) RETURN p LIMIT 1000
```

```cypher
// AddMember / AddSelf on groups
MATCH p=(:Base)-[:AddMember|AddSelf]->(g:Group) RETURN p LIMIT 1000
```

```cypher
// Writes over AdminSDHolder-protected objects beyond DA/EA/Administrators (hand-granted)
MATCH p=(s:Base)-[:GenericAll|GenericWrite|WriteDacl|WriteOwner|AddKeyCredentialLink|ForceChangePassword|AllExtendedRights]->(t:Base)
WHERE t.admincount = true
  AND NOT (t)-[:MemberOf*0..]->(:Group)-[:Owns|WriteDacl|WriteOwner|GenericAll|GenericWrite]->(:Base)
RETURN p LIMIT 1000
```

```cypher
// SID history (cross-trust inherited privilege)
MATCH p=(:Base)-[:HasSIDHistory]->(:Base) RETURN p
```

## Kerberos delegation

```cypher
// Unconstrained delegation (non-DC)
MATCH (c:Computer) WHERE c.unconstraineddelegation = true AND NOT coalesce(c.isdc,false) RETURN c
```

```cypher
// Constrained delegation (AllowedToDelegate)
MATCH p=(:Base)-[:AllowedToDelegate]->(:Computer) RETURN p
```

```cypher
// RBCD (AllowedToAct)
MATCH p=(:Base)-[:AllowedToAct]->(:Computer) RETURN p
```

```cypher
// Protected Users / sensitive — delegation won't forward their TGTs
MATCH (n:Base) WHERE n.sensitive = true OR (n)-[:MemberOf*1..]->(:Group {objectid: (n.objectid)}) RETURN n LIMIT 1000
```
_(If the last one is fussy in your BH version, use the built-in: `MATCH (g:Group) WHERE g.objectid ENDS WITH '-525' MATCH (n:Base) WHERE n.sensitive=true OR (n)-[:MemberOf*..]->(g) RETURN n`.)_

## Lateral movement

```cypher
MATCH p=(:Base)-[:AdminTo]->(:Computer) RETURN p LIMIT 1000
MATCH p=(:Base)-[:CanPSRemote]->(:Computer) RETURN p LIMIT 1000
MATCH p=(:Base)-[:CanRDP]->(:Computer) RETURN p LIMIT 1000
MATCH p=(:Base)-[:ExecuteDCOM]->(:Computer) RETURN p LIMIT 1000
MATCH p=(:Base)-[:ReadLAPSPassword]->(:Computer) RETURN p
MATCH p=(:Base)-[:ReadGMSAPassword]->(:Base) RETURN p
MATCH p=(:Computer)-[:HasSession]->(u:User) RETURN p LIMIT 1000
```

## ADCS

```cypher
// ESC1 candidates: enroll on a template that supplies subject / lacks security extension
MATCH p=(:Base)-[:Enroll]->(ct:CertTemplate)
WHERE ct.enrolleesuppliessubject = true OR ct.nosecurityextension = true
RETURN p LIMIT 1000
```

```cypher
// CA administration (ESC7 territory)
MATCH p=(:Base)-[:ManageCA|ManageCertificates]->(:EnterpriseCA) RETURN p
```

## Weak posture

```cypher
MATCH (u:User) WHERE u.passwordnotreqd = true AND u.enabled = true RETURN u
MATCH (u:User) WHERE u.pwdneverexpires = true AND u.enabled = true RETURN u
```

```cypher
// Domain policy deviations
MATCH (d:Domain) RETURN d.lockoutthreshold, d.minpwdlength, d.pwdproperties, d.machineaccountquota
```
