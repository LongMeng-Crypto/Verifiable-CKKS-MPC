#!/usr/bin/env python3
import csv
import json
import os
from pathlib import Path
import platform
import subprocess
import sys


# Records basic CPU, memory, and thread settings alongside each benchmark run.
def machine(path):
    cpu = next((line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')), platform.processor())
    memory = {line.split(':')[0]: int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith(('MemTotal:', 'MemAvailable:'))}
    result = {'cpu': cpu, 'logical_cpus': os.cpu_count(), 'memory_kib': memory, 'rayon_threads': os.environ.get('RAYON_NUM_THREADS'), 'go_threads': os.environ.get('GOMAXPROCS'), 'system': platform.platform(), 'git_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(), 'go_version': subprocess.check_output([os.environ.get('GO_BIN', 'go'), 'version'], text=True).strip(), 'rust_version': subprocess.check_output(['rustc', '--version'], text=True).strip(), 'git_dirty': bool(subprocess.check_output(['git', 'status', '--porcelain'], text=True).strip())}
    Path(path).write_text(json.dumps(result, indent=2) + '\n')


# Writes one row for each of the six independently measured proofs at each FRI profile.
def summarize(root):
    root = Path(root)
    fields = ['Profile', 'Party', 'Proof', 'Instances', 'Prover (s)', 'Prover trace (s)', 'Prover setup (s)', 'Verifier preprocessing (s)', 'Verification (ms)', 'Cold verification (s)', 'Proof (KiB)', 'Prover peak (MiB)', 'Verifier peak (MiB)', 'Rayon threads']
    rows = []
    notes = []
    for profile in ['b8', 'b16']:
        source = root / profile / 'summary.json'
        if not source.exists():
            continue
        data = json.loads(source.read_text())
        for proof in data['proofs']:
            p, v = proof['prover'], proof['verifier']
            rows.append([profile.upper(), proof['party'], {'kg': 'KG-PK', 'enc': 'ENC batch', 'dec': 'DEC-PK'}[proof['algorithm']], p['instances'], f"{p['prover_seconds']:.6f}", f"{p['trace_seconds']:.6f}", f"{p['setup_seconds']:.6f}", f"{v['preprocessing_seconds']:.6f}", f"{1000*v['verification_seconds']:.3f}", f"{v['cold_verification_seconds']:.6f}", f"{p['proof_bytes']/1024:.3f}", f"{p['peak_rss_kib']/1024:.1f}", f"{v['peak_rss_kib']/1024:.1f}", p['rayon_threads']])
        notes.append(f"{profile.upper()}: {data['correct_coefficients']}/{data['total_coefficients']} coefficients correct; server key generation {data['server_keygen_seconds']:.3f} s; server evaluation {data['server_evaluation_seconds']:.3f} s; wall {data['wall_seconds']:.3f} s.")
    if not rows:
        raise SystemExit('No completed profiles found.')
    with (root / 'comparison.csv').open('w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(fields)
        writer.writerows(rows)
    lines = ['| ' + ' | '.join(fields) + ' |', '| ' + ' | '.join(['---'] * len(fields)) + ' |']
    lines.extend('| ' + ' | '.join(map(str, row)) + ' |' for row in rows)
    lines += ['', 'Prover includes trace construction and checking, public setup, proving, and compact serialization. Verification includes proof decoding/public-opening reconstruction and cryptographic verification; preprocessing is reported separately. Setup is performed once per statement, while proof core samples are medians after warmup. Peak RSS is per Rust process, including preparation, and is not an incremental allocation measurement.', '', 'ENC batch is one proof of three independently randomized Boolean encryptions. Two KG proofs are reusable key setup; two ENC and two DEC proofs are the online request. Evaluation-key shares and server evaluation have no ZK proofs. The default large-ring parameters are toy parameters and do not provide 128-bit FHE security.', ''] + notes
    (root / 'comparison.md').write_text('\n'.join(lines) + '\n')
    print('\n'.join(lines))


# Dispatches machine recording or result summarization.
def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--machine':
        machine(sys.argv[2])
    elif len(sys.argv) == 2:
        summarize(sys.argv[1])
    else:
        raise SystemExit('Usage: summarize.py RESULTS_DIR | --machine PATH')


if __name__ == '__main__':
    main()
