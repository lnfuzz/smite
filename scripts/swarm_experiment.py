#!/usr/bin/env python3
"""Baseline vs. swarm campaigns for lnfuzz/smite#199.

One campaign is a group of N parallel AFL++ Nyx runners (-Y, one -M, rest -S).
The arms cross the generator configuration with how queues sync:

    base-full     all generators,        normal AFL++ sync (smitebot today)
    base-oneway   all generators,        AFL_NO_SYNC=1 on the secondaries
    swarm-oneway  per-runner generators, AFL_NO_SYNC=1 on the secondaries
    swarm-full    per-runner generators, normal AFL++ sync (off by default)

"oneway" is the setup morehouse proposed in #199: secondaries never import, so
their generator sets stay separate, while the main still imports from them all.
swarm-full lets secondaries import the main's mixed queue, which defeats the
point of separate sets; use --arms to add it.

Everything else (sharedir, mutator library, AFL++ flags, AFL++ seeds, cores) is
the same in all arms of a trial. Coverage is the union over the campaign's
runners, sampled during the run from each runner's fuzz_bitmap. The main's own
coverage is reported next to it.

Needs smite with SMITE_IR_GENERATORS (PR #371). Run and analyze need only the
standard library; matplotlib is optional and adds a plot.

    swarm_experiment.py plan    --trials 8
    swarm_experiment.py run     --out OUT --sharedir DIR --afl-dir DIR \\
                                --smite-dir DIR --trials 8 --hours 6
    swarm_experiment.py analyze --out OUT

`run` skips finished campaigns, so it can be stopped and started again. A
campaign with a runner that hangs or dies is thrown away and repeated with new
AFL++ seeds. The report counts these repeats per arm, because a hang that one
arm causes more often than another would bias the comparison.
"""

import argparse
import gzip
import itertools
import json
import os
import random
import shutil
import signal
import statistics
import subprocess
import sys
import time
from pathlib import Path

GENERATORS = [
    "AnnouncementSignatures",
    "ChannelAnnouncement",
    "ChannelUpdate",
    "NodeAnnouncement",
    "OpenChannel",
    "FundingCreated",
    "ChannelReady",
    "FundingFlow",
]
ARMS = ["base-full", "base-oneway", "swarm-oneway", "swarm-full"]
DEFAULT_ARMS = ARMS[:3]
# (baseline, swarm, what the difference means)
COMPARISONS = [
    ("base-oneway", "swarm-oneway", "generators only"),
    ("base-full", "swarm-oneway", "swarm vs. today's campaign"),
]
ATTEMPTS = 3
# A hung QEMU-Nyx prints the same warning forever; a healthy 6 h log stays far below this.
MAX_LOG_BYTES = 50_000_000
SCHEDULES = ["explore", "fast", "coe", "lin", "quad", "exploit", "rare"]


# ---------------------------------------------------------------- plan


def swarm_sets(trial, runners, seed):
    """Random half-size generator sets in complementary pairs.

    Runners 2k and 2k+1 split the generators between them, so every generator
    runs on exactly half of the runners and no campaign lacks one.
    """
    rng = random.Random(f"{seed}/sets/{trial}")
    sets = []
    while len(sets) < runners:
        half = set(rng.sample(GENERATORS, len(GENERATORS) // 2))
        pair = [
            [g for g in GENERATORS if g in half],
            [g for g in GENERATORS if g not in half],
        ]
        if pair[0] in sets:
            continue
        sets.extend(pair)
    return sets


def attempt_seeds(campaign, runners, attempt):
    """The planned AFL++ seeds, or fresh ones when a campaign is repeated."""
    if attempt == 1:
        return campaign["afl_seeds"]
    rng = random.Random(f"{campaign['afl_seeds']}/{attempt}")
    return [rng.randrange(1, 2**31) for _ in range(runners)]


def make_plan(trials, runners, seed, arms):
    """Campaigns in run order: one block per trial, arms shuffled in a block."""
    plan = []
    for trial in range(1, trials + 1):
        order = list(arms)
        random.Random(f"{seed}/order/{trial}").shuffle(order)
        rng = random.Random(f"{seed}/afl/{trial}")
        afl_seeds = [rng.randrange(1, 2**31) for _ in range(runners)]
        sets = swarm_sets(trial, runners, seed)
        for arm in order:
            plan.append(
                {
                    "trial": trial,
                    "arm": arm,
                    "oneway": arm.endswith("-oneway"),
                    "afl_seeds": afl_seeds,
                    "generators": sets if arm.startswith("swarm") else None,
                }
            )
    return plan


# ---------------------------------------------------------------- run


def modifier_hash(runner, name):
    """Port of modifier_hash() in smitebot/src/commands/start.rs."""
    h = 0xCBF29CE484222325
    for byte in runner.to_bytes(2, "little") + name.encode():
        h = ((h ^ byte) * 0x100000001B3) % 2**64
    return h % 100


def runner_strategy(runner, runners):
    """Port of runner_strategy() in start.rs for a custom-mutator scenario."""
    flags, env = [], {}
    if runner == 0:
        env["AFL_FINAL_SYNC"] = "1"
    else:
        flags += ["-p", SCHEDULES[runner % len(SCHEDULES)]]
        if modifier_hash(runner, "AFL_DISABLE_TRIM") < 60:
            env["AFL_DISABLE_TRIM"] = "1"
        if modifier_hash(runner, "-a") < 70:
            flags += ["-a", "binary"]
        p = modifier_hash(runner, "-P")
        if p < 60:
            flags += ["-P", "explore" if p < 40 else "exploit"]
        if modifier_hash(runner, "-Z") < 10:
            flags.append("-Z")
    if runners < 16:
        env["AFL_IMPORT_FIRST"] = "1"
    return flags, env


def runner_command(args, campaign, runner, afl_out, seeds):
    flags, env = runner_strategy(runner, args.runners)
    env.update(
        AFL_CUSTOM_MUTATOR_LIBRARY=str(mutator_path(args)),
        AFL_CUSTOM_MUTATOR_ONLY="1",
        AFL_FRAMESHIFT_DISABLE="1",
        AFL_NO_AFFINITY="1",
        AFL_NO_UI="1",
        AFL_NO_COLOR="1",
        AFL_FORKSRV_INIT_TMOUT="1800000",
        AFL_TESTCACHE_SIZE="50",
        AFL_HANG_TMOUT=str(2 * args.exec_timeout),
    )
    env["AFL_SYNC_TIME"] = str(args.sync_minutes)
    if campaign["oneway"] and runner != 0:
        env["AFL_NO_SYNC"] = "1"
    if campaign["generators"]:
        env["SMITE_IR_GENERATORS"] = ",".join(campaign["generators"][runner])
    cmd = [
        "taskset", "-c", str(args.cores[runner]),
        str(args.afl_dir / "afl-fuzz"), "-Y",
        "-i", str(seeds), "-o", str(afl_out),
        "-M" if runner == 0 else "-S", str(runner),
        "-s", str(campaign["afl_seeds"][runner]),
        "-V", str(int(args.hours * 3600)),
        # Without -t each runner derives its own limit from the trivial seed,
        # which is too short for real programs and differs between runners.
        "-t", str(args.exec_timeout),
        *flags, "--", str(args.sharedir),
    ]  # fmt: skip
    return cmd, env


def mutator_path(args):
    return args.smite_dir / "target" / "release" / "libsmite_ir_mutator.so"


def preflight(args):
    problems = []
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        problems.append("/dev/kvm is missing or not accessible (Nyx needs KVM)")
    for path in [
        args.afl_dir / "afl-fuzz",
        args.afl_dir / "libnyx.so",
        args.sharedir / "config.ron",
        mutator_path(args),
    ]:
        if not path.exists():
            problems.append(f"missing {path}")
    so = mutator_path(args)
    if so.exists() and b"SMITE_IR_GENERATORS" not in so.read_bytes():
        problems.append(f"{so} was built without SMITE_IR_GENERATORS support")
    if problems and not args.skip_preflight:
        sys.exit("cannot start:\n  " + "\n  ".join(problems))


def read_stats(path):
    try:
        lines = path.read_text().splitlines()
    except FileNotFoundError:
        return {}
    return {k.strip(): v.strip() for k, _, v in (l.partition(":") for l in lines)}


def snapshot(afl_out, dest, runners, elapsed):
    """Saves every runner's bitmap, compressed."""
    dest.mkdir(parents=True, exist_ok=True)
    for r in range(runners):
        bitmap = afl_out / str(r) / "fuzz_bitmap"
        if bitmap.exists():
            out = dest / f"{int(elapsed):07d}-{r}.gz"
            out.write_bytes(gzip.compress(bitmap.read_bytes(), 1))


class CampaignFailed(Exception):
    """A runner hung, died or never started."""


def check_runners(args, work, procs, elapsed):
    """Raises CampaignFailed when a runner hangs or died."""
    for r, p in enumerate(procs):
        if p.poll() is not None:
            if p.returncode != 0:
                raise CampaignFailed(f"runner {r} exited with code {p.returncode}")
            continue
        size = (work / f"runner-{r}.log").stat().st_size
        if size > MAX_LOG_BYTES:
            raise CampaignFailed(f"runner {r} hangs: its log grew to {size // 10**6} MB")
        # The main replays the secondaries' queues after -V (AFL_FINAL_SYNC),
        # and AFL++ need not update its files while it does.
        if r == 0 and elapsed > args.hours * 3600:
            limit = 3600
        else:
            limit = args.stall_seconds
        files = [work / "afl-out" / str(r) / f for f in ("fuzzer_stats", "plot_data")]
        idle = time.time() - max(f.stat().st_mtime for f in files if f.exists())
        if idle > limit:
            raise CampaignFailed(f"runner {r} hangs: no progress for {idle:.0f}s")


def set_aside(work):
    """Keeps the logs and stats of a failed campaign, without its bulk."""
    shutil.rmtree(work / "afl-out" / "workdir", ignore_errors=True)
    for log in work.glob("runner-*.log"):
        if log.stat().st_size > 1_000_000:
            os.truncate(log, 1_000_000)
    n = 1
    while (dest := work.with_name(work.name.replace(".partial", f".failed-{n}"))).exists():
        n += 1
    work.rename(dest)
    return dest


def kill_group(proc, sig):
    try:
        os.killpg(proc.pid, sig)
    except ProcessLookupError:
        pass


def run_campaign(args, campaign, final_dir, seeds):
    work = final_dir.with_name(final_dir.name + ".partial")
    if work.exists():
        set_aside(work)
    afl_out = work / "afl-out"
    afl_out.mkdir(parents=True)
    (work / "campaign.json").write_text(json.dumps(campaign, indent=2))

    base_env = {
        k: v for k, v in os.environ.items()
        if not k.startswith("AFL_") and k != "SMITE_IR_GENERATORS"
    }  # fmt: skip
    procs, logs, record = [], [], []
    try:
        for r in range(args.runners):
            cmd, env = runner_command(args, campaign, r, afl_out, seeds)
            record.append({"cmd": cmd, "env": env})
            log = open(work / f"runner-{r}.log", "w")
            logs.append(log)
            procs.append(
                subprocess.Popen(
                    cmd, env={**base_env, **env}, stdin=subprocess.DEVNULL,
                    stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                )
            )  # fmt: skip
        (work / "commands.json").write_text(json.dumps(record, indent=2))

        deadline = time.time() + args.boot_timeout
        while not all((afl_out / str(r) / "fuzzer_stats").exists() for r in range(args.runners)):
            dead = [r for r, p in enumerate(procs) if p.poll() is not None]
            if dead or time.time() > deadline:
                raise CampaignFailed(f"runners did not start (exited: {dead})")
            time.sleep(1)

        start = time.time()
        next_snap = 0.0
        # -V ends the runners.
        while any(p.poll() is None for p in procs):
            elapsed = time.time() - start
            check_runners(args, work, procs, elapsed)
            if elapsed >= next_snap:
                snapshot(afl_out, work / "bitmaps", args.runners, elapsed)
                next_snap += args.snapshot_seconds
            time.sleep(1)
        check_runners(args, work, procs, args.hours * 3600)
        snapshot(afl_out, work / "bitmaps", args.runners, args.hours * 3600)
    finally:
        # QEMU shares each runner's process group and can outlive afl-fuzz.
        for p in procs:
            kill_group(p, signal.SIGTERM)
        time.sleep(1)
        for p in procs:
            kill_group(p, signal.SIGKILL)
            p.wait()
        for log in logs:
            log.close()
    shutil.rmtree(afl_out / "workdir", ignore_errors=True)
    work.rename(final_dir)


def cmd_run(args):
    if len(args.cores) != args.runners:
        sys.exit(f"--cores must name {args.runners} cores")
    preflight(args)
    args.out.mkdir(parents=True, exist_ok=True)
    settings = {
        "trials": args.trials, "runners": args.runners, "hours": args.hours,
        "seed": args.seed, "arms": args.arms, "sync_minutes": args.sync_minutes,
        "cores": args.cores, "sharedir": str(args.sharedir),
        "exec_timeout": args.exec_timeout,
    }  # fmt: skip
    saved = args.out / "settings.json"
    finished = any((d / a).exists() for d in args.out.glob("trial-*") for a in ARMS)
    if saved.exists() and finished:
        old = json.loads(saved.read_text())
        changed = [k for k in settings if k != "trials" and settings[k] != old.get(k)]
        if changed:
            sys.exit(f"{args.out} holds an experiment with a different {', '.join(changed)}")
    saved.write_text(json.dumps(settings, indent=2))

    seeds = args.seed_dir
    if seeds is None:
        seeds = args.out / "seeds"
        seeds.mkdir(exist_ok=True)
        (seeds / "seed0").write_bytes(b"\x00")

    plan = make_plan(args.trials, args.runners, args.seed, args.arms)
    for i, campaign in enumerate(plan, 1):
        final_dir = args.out / f"trial-{campaign['trial']:02d}" / campaign["arm"]
        name = f"[{i}/{len(plan)}] trial {campaign['trial']} {campaign['arm']}"
        if final_dir.exists():
            print(f"{name}: already done", flush=True)
            continue
        print(f"{name}: started {time.strftime('%F %T')}", flush=True)
        for attempt in range(1, ATTEMPTS + 1):
            planned = attempt_seeds(campaign, args.runners, attempt)
            try:
                run_campaign(args, {**campaign, "afl_seeds": planned}, final_dir, seeds)
                break
            except CampaignFailed as error:
                kept = set_aside(final_dir.with_name(final_dir.name + ".partial"))
                print(f"{name}: attempt {attempt} failed, {error}. Kept in {kept}", flush=True)
        else:
            sys.exit(f"{name}: failed {ATTEMPTS} times, stopping")


# ---------------------------------------------------------------- analyze


def seen_edges(raw):
    """AFL++ virgin map as an int with bit i set when edge i was hit."""
    return int.from_bytes(raw.translate(SEEN), "little")


# 0xff means the edge was never hit.
SEEN = bytes([1] * 255 + [0])


def coverage_curve(campaign_dir):
    """[(seconds, union edges, main edges)], and the final union as a bit set."""
    by_time = {}
    for f in (campaign_dir / "bitmaps").glob("*.gz"):
        t, r = f.name[:-3].split("-")
        by_time.setdefault(int(t), {})[int(r)] = f
    latest, curve, size = {}, [], None
    union = 0
    for t in sorted(by_time):
        for r, f in by_time[t].items():
            raw = gzip.decompress(f.read_bytes())
            size = size or len(raw)
            # A bitmap caught halfway through its rewrite; the next one covers it.
            if len(raw) == size:
                latest[r] = seen_edges(raw)
                union |= latest[r]
            elif len(raw) > size:
                raise ValueError(f"{f}: bitmap size changed")
        curve.append((t, union.bit_count(), latest[0].bit_count() if 0 in latest else 0))
    return curve, union


def auc(curve, end):
    """Mean union coverage over [0, end]."""
    t0, c0, _ = curve[0]
    area = c0 * t0
    for t1, c1, _ in curve[1:]:
        area += (t1 - t0) * (c0 + c1) / 2
        t0, c0 = t1, c1
    return area / end


def sign_flip_p(diffs):
    """Two-sided exact paired permutation test on the mean difference."""
    observed = abs(sum(diffs))
    signs = itertools.product((1, -1), repeat=len(diffs))
    hits = sum(abs(sum(s * d for s, d in zip(ss, diffs))) >= observed - 1e-9 for ss in signs)
    return hits / 2 ** len(diffs)


def a12(xs, ys):
    """Chance that a value from xs beats one from ys."""
    wins = sum((x > y) + 0.5 * (x == y) for x in xs for y in ys)
    return wins / (len(xs) * len(ys))


def holm(ps):
    order = sorted(range(len(ps)), key=ps.__getitem__)
    out, worst = [0.0] * len(ps), 0.0
    for rank, i in enumerate(order):
        worst = max(worst, min(1.0, ps[i] * (len(ps) - rank)))
        out[i] = worst
    return out


def cmd_analyze(args):
    settings = json.loads((args.out / "settings.json").read_text())
    runners, end, arms = settings["runners"], settings["hours"] * 3600, settings["arms"]
    data, curves, only = {}, {}, {}
    for trial_dir in sorted(args.out.glob("trial-*")):
        for arm in arms:
            d = trial_dir / arm
            if not d.exists():
                continue
            curve, union = coverage_curve(d)
            stats = [read_stats(d / "afl-out" / str(r) / "fuzzer_stats") for r in range(runners)]
            execs = sum(int(s["execs_done"]) for s in stats)
            data[trial_dir.name, arm] = {
                "final": curve[-1][1], "auc": auc(curve, end), "execs": execs,
                "main": curve[-1][2],
                "crashes": sum(int(s.get("saved_crashes", 0)) for s in stats),
                "main_imports": int(stats[0].get("corpus_imported", 0)),
                "failed": len(list(trial_dir.glob(f"{arm}.failed-*"))),
                "other_imports": sum(int(s.get("corpus_imported", 0)) for s in stats[1:]),
            }  # fmt: skip
            curves.setdefault(arm, []).append(curve)
            only[arm] = only.get(arm, 0) | union

    lines = ["# Baseline vs. swarm", "", f"{runners} runners, {settings['hours']} h per campaign.", ""]
    lines += ["## Arms (medians)", "", "| Arm | Trials | Final union edges | Mean edges over time | Final edges on the main | Execs | Crashes saved | Imports: main / secondaries | Failed attempts (total) |", "|---|---|---|---|---|---|---|---|---|"]  # fmt: skip
    for arm in arms:
        rows = [v for (_, a), v in data.items() if a == arm]
        if rows:
            med = lambda k: statistics.median(r[k] for r in rows)
            lines.append(f"| {arm} | {len(rows)} | {med('final'):.0f} | {med('auc'):.0f} | {med('main'):.0f} | {med('execs'):.0f} | {med('crashes'):g} | {med('main_imports'):.0f} / {med('other_imports'):.0f} | {sum(r['failed'] for r in rows)} |")  # fmt: skip

    leaks = [f"{t} {a}" for (t, a), v in data.items() if a.endswith("-oneway") and v["other_imports"]]
    if leaks:
        lines += ["", f"WARNING: secondaries imported inputs in one-way arms: {', '.join(leaks)}."]

    tests = []
    trials = sorted({t for t, _ in data})
    for metric, label in [("final", "Final union edges"), ("auc", "Mean edges over time")]:
        for a, b, meaning in COMPARISONS:
            both = [t for t in trials if (t, a) in data and (t, b) in data]
            if both:
                base = [data[t, a][metric] for t in both]
                swarm = [data[t, b][metric] for t in both]
                tests.append((label, f"{b} - {a} ({meaning})", base, swarm))
    adjusted = holm([sign_flip_p([s - b for b, s in zip(x[2], x[3])]) for x in tests])
    lines += ["", "## Swarm minus baseline", "", "| Metric | Comparison | Pairs | Median difference | A12 | Holm-adjusted p |", "|---|---|---|---|---|---|"]  # fmt: skip
    for (label, comparison, base, swarm), p in zip(tests, adjusted):
        diff = statistics.median(s - b for b, s in zip(base, swarm))
        lines.append(f"| {label} | {comparison} | {len(base)} | {diff:+.0f} ({diff / statistics.median(base):+.1%}) | {a12(swarm, base):.2f} | {p:.3f} |")  # fmt: skip
    # With n pairs the smallest possible p is 2/2^n, before correction.
    pairs = max((len(x[2]) for x in tests), default=0)
    if pairs and 2 / 2**pairs * len(tests) > 0.05:
        lines += ["", f"{pairs} pairs cannot reach p < 0.05 after correction; read these as pilot numbers."]  # fmt: skip

    for a, b, _ in COMPARISONS:
        if a in only and b in only:
            new, lost = only[b] & ~only[a], only[a] & ~only[b]
            lines += ["", f"Edges over all trials: {new.bit_count()} only in {b}, {lost.bit_count()} only in {a}."]  # fmt: skip

    report = args.out / "report.md"
    report.write_text("\n".join(lines) + "\n")
    with open(args.out / "curves.csv", "w") as f:
        f.write("arm,trial_index,seconds,union_edges,main_edges\n")
        for arm, cs in curves.items():
            for i, curve in enumerate(cs, 1):
                f.writelines(f"{arm},{i},{t},{u},{m}\n" for t, u, m in curve)
    print(report.read_text())
    plot(args.out / "coverage.png", curves, arms, end)


def plot(path, curves, arms, end):
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed; skipped coverage.png (curves.csv has the data)")
        return
    grid = [end * i / 200 for i in range(201)]

    colors = {"base-full": "#4c78a8", "base-oneway": "#54a24b", "swarm-oneway": "#e4572e", "swarm-full": "#b279a2"}  # fmt: skip
    hours = [t / 3600 for t in grid]
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5), sharey=True)
    for ax, column, title in zip(axes, [1, 2], ["All runners (union)", "Main runner"]):
        for arm in arms:
            if arm not in curves:
                continue
            columns = [
                [max((p[column] for p in c if p[0] <= t), default=0) for c in curves[arm]]
                for t in grid
            ]
            ax.plot(hours, [statistics.median(c) for c in columns], color=colors[arm], label=arm)
            ax.fill_between(hours, [min(c) for c in columns], [max(c) for c in columns], color=colors[arm], alpha=0.15)  # fmt: skip
        ax.set(title=title, xlabel="Hours")
        ax.legend(loc="lower right")
    axes[0].set_ylabel("Edges (median, min to max)")
    fig.tight_layout()
    fig.savefig(path, dpi=150)


# ---------------------------------------------------------------- cli


def cmd_plan(args):
    for c in make_plan(args.trials, args.runners, args.seed, args.arms):
        print(f"trial {c['trial']:2d}  {c['arm']}")
        for r, gens in enumerate(c["generators"] or []):
            print(f"            runner {r}: {','.join(gens)}")
    total = args.trials * len(args.arms) * args.hours
    print(f"\n{args.trials * len(args.arms)} campaigns x {args.hours:g} h = {total:g} h ({total / 24:.1f} days)")


def arm_list(text):
    arms = text.split(",")
    if unknown := set(arms) - set(ARMS):
        raise argparse.ArgumentTypeError(f"unknown arms: {', '.join(sorted(unknown))}")
    return arms


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(required=True)

    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--trials", type=int, default=8)
    shared.add_argument("--runners", type=int, default=4)
    shared.add_argument("--hours", type=float, default=6.0, help="fuzzing time per campaign")
    shared.add_argument("--seed", type=int, default=199, help="fixes sets, order and AFL++ seeds")
    shared.add_argument("--arms", type=arm_list, default=DEFAULT_ARMS, help="comma-separated subset of arms")

    plan = sub.add_parser("plan", parents=[shared], help="print the campaigns without running them")
    plan.set_defaults(func=cmd_plan)

    run = sub.add_parser("run", parents=[shared], help="run every campaign that is not done")
    run.add_argument("--out", required=True, type=Path)
    run.add_argument("--sharedir", required=True, type=Path, help="prepared Nyx sharedir")
    run.add_argument("--afl-dir", required=True, type=Path)
    run.add_argument("--smite-dir", required=True, type=Path)
    run.add_argument("--seed-dir", type=Path)
    run.add_argument("--cores", type=lambda s: [int(c) for c in s.split(",")], default=[0, 1, 2, 3])
    run.add_argument("--sync-minutes", type=int, default=20, help="AFL_SYNC_TIME; AFL++ halves it for the main")
    run.add_argument("--exec-timeout", type=int, default=2000, help="AFL++ -t in ms, as in smite-orchestrator.py")
    run.add_argument("--stall-seconds", type=float, default=300, help="give up on a runner after this long without progress")
    run.add_argument("--snapshot-seconds", type=float, default=300)
    run.add_argument("--boot-timeout", type=float, default=1800)
    run.add_argument("--skip-preflight", action="store_true", help=argparse.SUPPRESS)
    run.set_defaults(func=cmd_run)

    analyze = sub.add_parser("analyze", help="write report.md, curves.csv and coverage.png")
    analyze.add_argument("--out", required=True, type=Path)
    analyze.set_defaults(func=cmd_analyze)

    args = p.parse_args()
    if getattr(args, "runners", 2) % 2:
        p.error("--runners must be even: swarm sets come in complementary pairs")
    for name in ["out", "sharedir", "afl_dir", "smite_dir", "seed_dir"]:
        if getattr(args, name, None):
            setattr(args, name, getattr(args, name).resolve())
    args.func(args)


if __name__ == "__main__":
    main()
