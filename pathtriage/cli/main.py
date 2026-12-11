"""PathTriage CLI.

W2:  `pathtriage scan --provider aws --profile <p>`     enumerate + build graph
W5:  `pathtriage discover --provider aws --profile <p>` enumerate attack paths
W5:  `pathtriage rank --provider aws --profile <p>`     score paths under rubric v1
"""
from __future__ import annotations

import argparse
import sys

from pathtriage import __version__

# Exit codes. EXIT_FINDINGS is reserved rather than used: it is what `analyze`
# will return once a path can carry a scoping verdict, and naming it here keeps
# a later version from picking a different number for the same meaning.
EXIT_OK, EXIT_FINDINGS, EXIT_CANNOT_RUN = 0, 1, 2


def cmd_scan(args: argparse.Namespace) -> int:
    if args.provider != "aws":
        print(
    "[!] Azure enumeration is not implemented in this release.\n"
    "    The eight Azure attack paths are documented under attacks/Z*/ "
    "with verified execution logs;\n"
    "    graph integration is future work (see README).",
    file=sys.stderr,
)
        return 2
    from pathtriage.enumerators.aws import AwsEnumerator
    from pathtriage.graph.builder import build_graph, summarise

    print(f"[*] enumerating AWS IAM (profile={args.profile}, region={args.region})")
    inventory = AwsEnumerator(profile=args.profile, region=args.region).enumerate()
    if inventory.is_empty():
        print("[-] no principals found -- check credentials/permissions", file=sys.stderr)
        return 1
    graph = build_graph(inventory)
    print(f"[+] {summarise(graph)}")
    print("[*] principals:")
    for entity in (*inventory.users, *inventory.roles):
        n = len(entity.attached_policy_arns) + len(entity.inline_policy_names)
        print(f"    - [{entity.kind}] {entity.name} ({n} policies)")
    if args.output:
        nx_write(graph, args.output)
        print(f"[+] graph written to {args.output}")
    return 0


def _load_inventory(args: argparse.Namespace):
    """Load inventory from fixture JSON or via real AWS enumeration."""
    if getattr(args, "fixture", None):
        from pathtriage.enumerators.fixture import load_fixture
        print(f"[*] loading inventory from fixture: {args.fixture}")
        return load_fixture(args.fixture)
    if args.provider != "aws":
        print(
    "[!] Azure enumeration is not implemented in this release.\n"
    "    The eight Azure attack paths are documented under attacks/Z*/ "
    "with verified execution logs;\n"
    "    graph integration is future work (see README).",
    file=sys.stderr,
)
        return None
    from pathtriage.enumerators.aws import AwsEnumerator
    print(f"[*] enumerating AWS IAM (profile={args.profile}, region={args.region})")
    return AwsEnumerator(profile=args.profile, region=args.region).enumerate()


def cmd_discover(args: argparse.Namespace) -> int:
    from pathtriage.graph.builder import build_graph
    from pathtriage.discovery.bfs import discover_paths

    inventory = _load_inventory(args)
    if inventory is None:
        return 2
    if inventory.is_empty():
        print("[-] no principals found", file=sys.stderr)
        return 1
    graph = build_graph(inventory)
    print("[*] discovering paths from user nodes...")
    paths = discover_paths(graph)
    print(f"[+] {len(paths)} paths discovered")

    display = paths if not args.limit else paths[:args.limit]
    for i, path in enumerate(display, 1):
        src = graph.nodes[path.source].get("label", path.source)
        tgt = graph.nodes[path.target].get("label", path.target)
        edge_summary = " -> ".join(path.edge_types) if path.edges else "(direct)"
        print(f"  {i:3d}. [{path.hop_count} hops] {src} -> {tgt}  ({edge_summary})")

    if args.output:
        _write_paths_json(paths, graph, args.output)
        print(f"[+] {len(paths)} paths written to {args.output}")
    return 0


def cmd_rank(args: argparse.Namespace) -> int:
    from pathtriage.graph.builder import build_graph
    from pathtriage.discovery.bfs import discover_paths
    from pathtriage.scoring.rubric import rank_paths

    inventory = _load_inventory(args)
    if inventory is None:
        return 2
    if inventory.is_empty():
        print("[-] no principals found", file=sys.stderr)
        return 1
    graph = build_graph(inventory)
    paths = discover_paths(graph)
    scored = rank_paths(paths, graph)

    print(f"[+] {len(scored)} paths scored under rubric v1 (weights 0.30/0.20/0.30/0.20)")
    print("[*] ranked most-to-least exploitable:")
    display = scored if not args.limit else scored[:args.limit]
    for i, sp in enumerate(display, 1):
        src = graph.nodes[sp.path.source].get("label", sp.path.source)
        tgt = graph.nodes[sp.path.target].get("label", sp.path.target)
        print(
            f"  {i:3d}. score={sp.score:.2f}  "
            f"d_edge={sp.d_edge} h={sp.h} delta_p={sp.delta_p} d_det={sp.d_det}"
        )
        print(f"       {src} -> {tgt}")

    if args.output:
        _write_scored_json(scored, graph, args.output)
        print(f"[+] {len(scored)} scored paths written to {args.output}")
    return 0


def cmd_detail(args: argparse.Namespace) -> int:
    """Show edge-by-edge detail for a single ranked path."""
    from pathtriage.graph.builder import build_graph
    from pathtriage.discovery.bfs import discover_paths
    from pathtriage.scoring.rubric import rank_paths

    inventory = _load_inventory(args)
    if inventory is None:
        return 2
    if inventory.is_empty():
        print("[-] no principals found", file=sys.stderr)
        return 1
    graph = build_graph(inventory)
    paths = discover_paths(graph)
    scored = rank_paths(paths, graph)

    if args.rank < 1 or args.rank > len(scored):
        print(f"[-] rank {args.rank} out of range (1..{len(scored)})", file=sys.stderr)
        return 1
    sp = scored[args.rank - 1]

    print(f"[*] path #{args.rank} of {len(scored)}  (score={sp.score:.2f})")
    print(f"    source  : {graph.nodes[sp.path.source].get('label', sp.path.source)}")
    print(f"    target  : {graph.nodes[sp.path.target].get('label', sp.path.target)}")
    print(f"    hops    : {sp.path.hop_count}")
    print(f"    edges   :")
    for i, (a, b, rel) in enumerate(sp.path.edges, 1):
        a_lbl = graph.nodes[a].get("label", a)
        b_lbl = graph.nodes[b].get("label", b)
        print(f"      {i}. [{rel:15s}] {a_lbl}  ->  {b_lbl}")
    print(f"    rubric  :")
    print(f"      d_edge  = {sp.d_edge}  (per-edge difficulty)")
    print(f"      h       = {sp.h}       (hop count)")
    print(f"      delta_p = {sp.delta_p} (privilege delta)")
    print(f"      d_det   = {sp.d_det}   (detection difficulty)")
    return 0


def _write_paths_json(paths, graph, output_path: str) -> None:
    import json
    data = [_serialise_path(p, graph) for p in paths]
    with open(output_path, "w") as f:
        json.dump({"schema": "pathtriage.paths.v1", "paths": data}, f, indent=2)


def _write_scored_json(scored, graph, output_path: str) -> None:
    import json
    data = []
    for sp in scored:
        entry = _serialise_path(sp.path, graph)
        entry["score"] = sp.score
        entry["rubric"] = {
            "d_edge": sp.d_edge, "h": sp.h,
            "delta_p": sp.delta_p, "d_det": sp.d_det,
        }
        data.append(entry)
    with open(output_path, "w") as f:
        json.dump({"schema": "pathtriage.scored_paths.v1", "paths": data}, f, indent=2)


def _serialise_path(path, graph) -> dict:
    return {
        "source": path.source,
        "source_label": graph.nodes[path.source].get("label", path.source),
        "target": path.target,
        "target_label": graph.nodes[path.target].get("label", path.target),
        "hop_count": path.hop_count,
        "edges": [
            {"from": a, "to": b, "rel": rel}
            for (a, b, rel) in path.edges
        ],
    }


def nx_write(graph, path: str) -> None:
    import networkx as nx
    nx.write_graphml(graph, path)


def cmd_gather(args: argparse.Namespace) -> int:
    """Read an account into a snapshot file. The only command that needs access."""
    from pathtriage.collect.aws import gather
    from pathtriage import snapshot as S

    if args.provider != "aws":
        print(f"[!] gather is implemented for aws, not {args.provider}", file=sys.stderr)
        return EXIT_CANNOT_RUN

    print(f"[*] reading the account (profile={args.profile or 'default'})")
    snap = gather(profile=args.profile, region=args.region,
                  object_stats=args.object_stats)
    S.write(snap, args.out)

    print(f"[+] account {snap.account or 'unknown'}, "
          f"{len(snap.identities)} identities, "
          f"{len(snap.policies)} managed policy documents")
    denied = snap.gaps_for(S.DENIED)
    if denied:
        # Named rather than counted, because the operator reading this line is
        # usually the one who can grant the missing permission.
        print(f"[!] {len(denied)} read(s) were refused, so the snapshot is "
              f"incomplete and the analysis will say so")
        for g in denied[:5]:
            print(f"      {g.what}: {g.scope}")
        if len(denied) > 5:
            print(f"      ... and {len(denied) - 5} more")
    print(f"[+] written to {args.out}")
    if snap.is_empty():
        print("[-] no identities were readable", file=sys.stderr)
        return EXIT_CANNOT_RUN
    return EXIT_OK


def cmd_analyze(args: argparse.Namespace) -> int:
    """Work from a snapshot file. Makes no calls to any provider."""
    from pathtriage import snapshot as S

    try:
        snap = S.read(args.snapshot)
    except (OSError, S.Unreadable) as e:
        print(f"[-] {e}", file=sys.stderr)
        return EXIT_CANNOT_RUN

    kinds = {}
    for ident in snap.identities.values():
        kinds[ident.get("kind", "?")] = kinds.get(ident.get("kind", "?"), 0) + 1
    shape = ", ".join(f"{n} {k}" if n == 1 else f"{n} {k}s"
                      for k, n in sorted(kinds.items())) or "none"
    stores = {}
    for r in snap.resources.values():
        kind = str(r.get("type", "?")).rsplit(":", 1)[-1]
        stores[kind] = stores.get(kind, 0) + 1
    trails = (snap.records or {}).get("trails") or []

    print(f"Snapshot: {snap.provider} account {snap.account or 'unknown'}, "
          f"gathered {snap.collected_at}")
    print(f"  identities {len(snap.identities)} ({shape})")
    print(f"  managed policy documents {len(snap.policies)}")
    print(f"  data stores {len(snap.resources)}"
          + (f" ({', '.join(f'{n} {k}' if n == 1 else f'{n} {k}s'
                            for k, n in sorted(stores.items()))})"
             if stores else ""))
    print(f"  regions walked {len(snap.regions)}")
    print(f"  trails {len(trails)}"
          + (f", {sum(1 for t in trails if t.get('logging'))} logging"
             if trails else ""))
    print()

    print("Paths")
    print("-" * 72)
    print("  no (identity, store) pair carries a verdict yet. The snapshot")
    print("  holds the reach side and the evidence side, and the computation")
    print("  that decides whether access could be established, or ruled out,")
    print("  is not written yet. This command reports coverage only.")
    print()

    print("What this snapshot could not read")
    print("-" * 72)
    if not snap.gaps:
        print("  nothing: every read this version makes succeeded")
    for reason in (S.DENIED, S.FAILED, S.TRUNCATED, S.NOT_COLLECTED):
        group = snap.gaps_for(reason)
        if not group:
            continue
        print(f"  {reason.replace('_', ' '):14s} {len(group)}")
        for g in group[:args.limit or len(group)]:
            scope = f": {g.scope}" if g.scope else ""
            print(f"      {g.what}{scope}")
        if args.limit and len(group) > args.limit:
            print(f"      ... and {len(group) - args.limit} more")
    return EXIT_OK


def cmd_check(args: argparse.Namespace) -> int:
    """One store, one answer. The narrow first run."""
    from pathtriage import check as C
    from pathtriage import snapshot as S

    if args.second is not None:
        snapshot, target = args.first, args.second
    else:
        snapshot, target = args.snapshot, args.first
    try:
        service, arn, name = C.parse_target(target)
    except ValueError as e:
        print(f"[-] {e}", file=sys.stderr)
        return EXIT_CANNOT_RUN
    if service != "s3":
        print(f"[!] check reads S3 stores in this version, not {service}",
              file=sys.stderr)
        return EXIT_CANNOT_RUN

    if snapshot:
        try:
            snap = S.read(snapshot)
        except (OSError, S.Unreadable) as e:
            print(f"[-] {e}", file=sys.stderr)
            return EXIT_CANNOT_RUN
    else:
        import boto3
        from pathtriage.collect.aws import AwsCollector
        from pathtriage.collect.records import RecordCollector
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        collector = AwsCollector(session)
        snap = S.Snapshot(provider="aws", account="", collected_at=S.now())
        who, ok = collector._try(snap, "caller identity", "account",
                                 session.client("sts").get_caller_identity)
        snap.account = who.get("Account", "") if ok else ""
        where, _ = collector._try(
            snap, "bucket region", name,
            lambda: session.client("s3").get_bucket_location(
                Bucket=name).get("LocationConstraint"))
        region = where or args.region or session.region_name or "us-east-1"
        snap.regions = [region]
        snap.resources[arn] = {"type": "AWS::S3::Bucket", "name": name,
                               "region": region, "resource_policy": None}
        RecordCollector(session, collector).collect(snap)

    from pathtriage import blind as B
    window = None
    if args.window_start or args.window_end:
        if not (args.window_start and args.window_end):
            print("[-] a window needs both --window-start and --window-end",
                  file=sys.stderr)
            return EXIT_CANNOT_RUN
        window = (args.window_start, args.window_end)
    kept = B.evidence_retention(snap)
    answer = C.verdict_for(snap, arn, service, window,
                           retention_days=kept["days"],
                           allow_unverified=args.allow_unverified_logs)
    print(f"{arn}")
    if window:
        print(f"  window {window[0]} to {window[1]}")
    print()
    print("  evidence")
    for r in answer["rungs"]:
        mark = "yes" if r["available"] else " no"
        print(f"    {mark}  {r['rung']:14s} {r['source'] or r['why']}")
    print()
    print(f"  record on access:  {answer['verdict'].upper()}")
    print(f"  resolution:        {answer['resolution']}")
    print(f"  names objects:     {'yes' if answer['can_name_objects'] else 'no'}")
    print(f"  can exclude:       {'yes' if answer['can_rule_out'] else 'NO'}")
    print(f"  why:               {answer['why']}")
    for block in answer["blocks"]:
        print(f"  blocks exclusion:  {block}")
    for limit in answer["limits"]:
        print(f"  limit:             {limit}")
    if window is None:
        print("  no window given, so only the present state of logging was")
        print("  checked. Pass --window-start and --window-end to test")
        print("  whether the record covers the span under investigation.")
    denied = snap.gaps_for(S.DENIED)
    if denied:
        print(f"  not readable:      {len(denied)} "
              f"({', '.join(sorted({g.what for g in denied}))})")
    print()
    if not answer["can_rule_out"]:
        print("No evidence source covers this store. A breach touching it")
        print("could not be narrowed, and every record in it would be inside")
        print("the notification set.")
        return EXIT_FINDINGS
    if not answer["can_name_objects"]:
        print("Access can be bounded but not named. Narrowing stops at the")
        print("store, so every record stays in unless the bound excludes it")
        print("by size.")
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_window(args: argparse.Namespace) -> int:
    """How long credentials outlive the record of their use."""
    from pathtriage import blind as B
    from pathtriage import snapshot as S

    try:
        snap = S.read(args.snapshot)
    except (OSError, S.Unreadable) as e:
        print(f"[-] {e}", file=sys.stderr)
        return EXIT_CANNOT_RUN

    kept = B.evidence_retention(snap, kind=args.kind)
    print(f"Evidence retention for {args.kind} events: "
          f"{B._describe(kept['days'])}  ({kept['basis']}, {kept['what']})")
    for option in kept["considered"]:
        counted = "  " if option["kind"] == args.kind else "x "
        print(f"  {counted}{B._describe(option['days']):>12s}  "
              f"{option['kind']:10s} {option['what']}")
    print("    x = a source of the other kind, not counted")
    print()

    lag = B.detection_lag(args.detection_lag)
    if lag["days"] is None:
        print("Detection lag: not given, so the window below assumes the")
        print("investigation opens the moment the credential is used. Pass")
        print("--detection-lag with your own figure, or internal / external /")
        print("global for a published median.")
    else:
        effective = B.effective_retention(kept, lag)
        print(f"Detection lag: {B._describe(lag['days'])}  "
              f"({lag['basis']}, {lag['claim']['note']})")
        print(f"Evidence left once that lag is spent: "
              f"{B._describe(effective['days'])}")
        if effective["covers_the_compromise"] is False:
            print("  The lag outruns retention, so the record has already")
            print("  closed over the compromise itself before anyone looks.")
    print()

    rows = B.worst(snap, args.detection_lag)
    if not rows:
        print("  no identities in this snapshot")
        return EXIT_CANNOT_RUN
    print("Credentials against that retention")
    worst = 0
    for row in rows[: args.limit or len(rows)]:
        if row["bounded"] is None:
            mark = "  ?  "
        elif row["bounded"] is False:
            mark = " GAP "
            worst += 1
        elif row["days"]:
            mark = " GAP "
            worst += 1
        else:
            mark = "  ok "
        span = ("unbounded" if row["bounded"] is False
                else "unknown" if row["bounded"] is None
                else B._describe(row["days"]))
        print(f"  {mark} {span:>10s}  {row['kind']:5s} {row['name']}")
        print(f"              {row['why']}")
    print()
    if worst:
        print(f"{worst} identit(ies) can be used over a span no evidence")
        print("covers. Activity in that span can be neither shown nor ruled")
        print("out, and no later investigation recovers it.")
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_tamper(args: argparse.Namespace) -> int:
    """Who can reach the data and also destroy the record of reaching it."""
    from pathtriage import snapshot as S
    from pathtriage import tamper as T

    try:
        snap = S.read(args.snapshot)
    except (OSError, S.Unreadable) as e:
        print(f"[-] {e}", file=sys.stderr)
        return EXIT_CANNOT_RUN

    rows = T.findings(snap)
    head = T.headline(rows)
    targets = T.evidence_targets(snap)

    print(head["line"].upper())
    print()
    if not targets:
        print("  no trail or event data store in this snapshot, so there is")
        print("  no record to destroy. Whether anything is recorded at all is")
        print("  a separate question, which check answers per store.")
        print()

    for row in rows[: args.limit or len(rows)]:
        if not (row["reaches"] or row["tampers"]):
            continue
        mark = "BOTH" if row["both"] else "    "
        print(f"  {mark}  {row['kind']:5s} {row['name']}")
        for hit in row["reaches"][:4]:
            print(f"          reaches  {hit['name']}  ({hit['action']})")
        if len(row["reaches"]) > 4:
            print(f"          reaches  ... and {len(row['reaches']) - 4} more")
        for effect in row["effects"]:
            actions = sorted({t["action"] for t in row["tampers"]
                              if t["effect"] == effect})
            print(f"          can {effect}: {', '.join(actions[:3])}"
                  + (f" +{len(actions) - 3}" if len(actions) > 3 else ""))
        print()

    if head["count"]:
        print("For these identities an absent event proves nothing: the access")
        print("and the means to leave no trace are held by the same principal,")
        print("so logging being on does not license an exclusion.")
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_freeze(args: argparse.Namespace) -> int:
    """Emit the commands that stop the evidence from expiring."""
    from pathtriage import freeze as F
    from pathtriage import snapshot as S

    try:
        snap = S.read(args.snapshot)
    except (OSError, S.Unreadable) as e:
        print(f"[-] {e}", file=sys.stderr)
        return EXIT_CANNOT_RUN

    result = F.plan(snap, lock_mode=args.lock_mode, lock_days=args.lock_days)
    if not result["steps"]:
        print("Nothing to freeze: no log destination in this snapshot expires")
        print("on a schedule.")
        for gap in result["gaps"]:
            print(f"  gap: {gap}")
        return EXIT_OK

    print("Run these now, in this order. An investigation outlives most")
    print("retention periods, so the first job is to stop the clock.")
    print()
    for step in result["steps"]:
        flag = "" if step["reversible"] else "   [CANNOT BE UNDONE]"
        print(f"  {step['order']}. {step['what']}{flag}")
        print(f"     {step['why']}")
        print(f"     {step['command']}")
        print()
    for gap in result["gaps"]:
        print(f"  gap: {gap}")
    if result["irreversible"]:
        print(f"{len(result['irreversible'])} step(s) cannot be undone. "
              "Enabling an")
        print("object lock on a bucket is permanent, and versioning on that")
        print("bucket can never be suspended again. Read them before running.")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pathtriage", description="IAM attack-path discovery")
    parser.add_argument("--version", action="version", version=f"pathtriage {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    gather = sub.add_parser(
        "gather", help="read an account into a snapshot file (needs credentials)")
    gather.add_argument("--provider", choices=["aws", "azure"], default="aws")
    gather.add_argument("--profile", default=None, help="named credentials profile")
    gather.add_argument(
        "--region", default=None,
        help="region for the API endpoints; the profile or environment decides "
             "when this is not given")
    gather.add_argument("--out", required=True, help="write the snapshot here")
    gather.add_argument("--object-stats", action="store_true",
                        help="list object sizes per bucket, which the size "
                             "argument needs and an incident does not; off by "
                             "default so gather stays quick")
    gather.set_defaults(func=cmd_gather)

    analyze = sub.add_parser(
        "analyze", help="work from a snapshot file, with no account access")
    analyze.add_argument("snapshot", help="a snapshot written by gather")
    analyze.add_argument("--limit", type=int, default=0,
                         help="show only the first N gaps of each kind (0 = all)")
    analyze.set_defaults(func=cmd_analyze)

    check = sub.add_parser(
        "check", help="one store: could a breach touching it be narrowed")
    # Two positionals so the form matches the other commands, which all take
    # the snapshot first. One positional is the target and the run goes live.
    check.add_argument("first", metavar="SNAPSHOT",
                       help="a snapshot file, or the target for a live run")
    check.add_argument("second", metavar="TARGET", nargs="?",
                       help="an ARN, an s3:// URL, or a bucket name")
    check.add_argument("--snapshot", default=None,
                       help="read a snapshot instead of the account")
    check.add_argument("--window-start", default=None,
                       help="ISO time the window opens, e.g. 2026-11-01T00:00Z")
    check.add_argument("--window-end", default=None,
                       help="ISO time the window closes")
    check.add_argument("--allow-unverified-logs", action="store_true",
                       help="accept a trail with log file validation off; "
                            "without this an unvalidated log supports no "
                            "exclusion")
    check.add_argument("--profile", default=None)
    check.add_argument("--region", default=None)
    check.set_defaults(func=cmd_check)

    window = sub.add_parser(
        "window", help="how long credentials outlive the evidence of their use")
    window.add_argument("snapshot")
    window.add_argument("--detection-lag", default=None,
                        help="days between the compromise and the moment "
                             "anyone starts looking, or internal / external / "
                             "global for a published median")
    window.add_argument("--limit", type=int, default=0)
    window.add_argument("--kind", choices=["data", "management"],
                        default="data",
                        help="which evidence the window is measured against")
    window.set_defaults(func=cmd_window)

    tamper = sub.add_parser(
        "tamper", help="who can reach the data and also destroy the evidence")
    tamper.add_argument("snapshot")
    tamper.add_argument("--limit", type=int, default=0)
    tamper.set_defaults(func=cmd_tamper)

    freeze = sub.add_parser(
        "freeze", help="commands that stop the evidence from expiring")
    freeze.add_argument("snapshot")
    freeze.add_argument("--lock-mode", choices=["GOVERNANCE", "COMPLIANCE"],
                        default="GOVERNANCE",
                        help="COMPLIANCE cannot be lifted by anyone, the "
                             "account root included")
    freeze.add_argument("--lock-days", type=int, default=365)
    freeze.set_defaults(func=cmd_freeze)

    scan = sub.add_parser("scan", help="enumerate a provider and build the attack graph")
    scan.add_argument("--provider", choices=["aws", "azure"], required=True)
    scan.add_argument("--profile", default=None, help="named credentials profile")
    scan.add_argument("--region", default="ap-southeast-2")
    scan.add_argument("--output", default=None, help="write graph as GraphML to this path")
    scan.set_defaults(func=cmd_scan)

    discover = sub.add_parser("discover", help="enumerate attack paths from the IAM graph")
    discover.add_argument("--provider", choices=["aws", "azure"], default="aws")
    discover.add_argument("--profile", default=None, help="named credentials profile")
    discover.add_argument("--region", default="ap-southeast-2")
    discover.add_argument("--fixture", default=None, help="load inventory from JSON fixture (offline mode)")
    discover.add_argument("--output", default=None, help="write paths as JSON to this path")
    discover.add_argument("--limit", type=int, default=0, help="show only top-N paths (0 = all)")
    discover.set_defaults(func=cmd_discover)

    rank = sub.add_parser("rank", help="score discovered paths under the rubric")
    rank.add_argument("--provider", choices=["aws", "azure"], default="aws")
    rank.add_argument("--profile", default=None, help="named credentials profile")
    rank.add_argument("--region", default="ap-southeast-2")
    rank.add_argument("--fixture", default=None, help="load inventory from JSON fixture (offline mode)")
    rank.add_argument("--output", default=None, help="write scored paths as JSON to this path")
    rank.add_argument("--limit", type=int, default=0, help="show only top-N paths (0 = all)")
    rank.set_defaults(func=cmd_rank)

    detail = sub.add_parser("detail", help="deep-dive into a single ranked path")
    detail.add_argument("--provider", choices=["aws", "azure"], default="aws")
    detail.add_argument("--profile", default=None, help="named credentials profile")
    detail.add_argument("--region", default="ap-southeast-2")
    detail.add_argument("--fixture", default=None, help="load inventory from JSON fixture (offline mode)")
    detail.add_argument("--rank", type=int, default=1, help="rank of the path to inspect (1-indexed)")
    detail.set_defaults(func=cmd_detail)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
