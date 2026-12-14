#!/usr/bin/env python3
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys


# Records basic CPU, memory, and thread settings alongside each benchmark run.
def machine(path):
    cpu = next((line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')), platform.processor())
    memory = {line.split(':')[0]: int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith(('MemTotal:', 'MemAvailable:'))}
    result = {'go_memory_target': os.environ.get('GOMEMLIMIT'), 'cpu': cpu, 'logical_cpus': os.cpu_count(), 'memory_kib': memory, 'rayon_threads': os.environ.get('RAYON_NUM_THREADS'), 'go_threads': os.environ.get('GOMAXPROCS'), 'system': platform.platform(), 'git_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(), 'go_version': subprocess.check_output([os.environ.get('GO_BIN', 'go'), 'version'], text=True).strip(), 'rust_version': subprocess.check_output(['rustc', '--version'], text=True).strip(), 'git_dirty': bool(subprocess.check_output(['git', 'status', '--porcelain'], text=True).strip())}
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
    lines = [write_table(root, 'comparison', fields, rows),'', 'Prover includes trace construction and checking, public setup, proving, and compact serialization. Verification includes proof decoding/public-opening reconstruction and cryptographic verification; preprocessing is reported separately. Setup is performed once per statement, while proof core samples are medians after warmup. Peak RSS is per Rust process, including preparation, and is not an incremental allocation measurement.', '', 'ENC batch is one proof of three independently randomized Boolean encryptions. Two KG proofs are reusable key setup; two ENC and two DEC proofs are the online request. Evaluation-key shares and server evaluation have no ZK proofs. The default large-ring parameters are toy parameters and do not provide 128-bit FHE security.', ''] + notes
    (root / 'comparison.md').write_text('\n'.join(lines) + '\n')
    print('\n'.join(lines))


# Formats scaled samples as a median and interquartile range.
def display(values, scale=1):
    samples = [value * scale for value in values]
    iqr = 0.0
    if len(samples) > 1:
        q1, _, q3 = statistics.quantiles(samples, n=4, method='inclusive')
        iqr = q3 - q1
    return f'{statistics.median(samples):.4g} ({iqr:.4g})'


# Writes one table to CSV and returns the corresponding Markdown.
def write_table(root, name, fields, rows):
    with (root / f'{name}.csv').open('w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(fields)
        writer.writerows(rows)
    return '\n'.join([
        '| ' + ' | '.join(fields) + ' |',
        '| ' + ' | '.join(['---'] * len(fields)) + ' |',
        *['| ' + ' | '.join(map(str, row)) + ' |' for row in rows],
    ])


# Checks the derived parameter file against the audited preset and records the matching estimate.
def check_preset(parameters, manifest):
    source = Path(parameters)
    audit = json.loads(Path(manifest).read_text())
    if hashlib.sha256(source.read_bytes()).hexdigest() != audit['parameters_sha256']:
        raise SystemExit('N=65536 parameters differ from the audited candidate.')
    (source.parent / 'security-estimate.json').write_text(json.dumps(audit, indent=2) + '\n')


# Summarizes whole flows, server phases, proof costs, and logical protocol payloads.
def summarize_e2e(path):
    root = Path(path)
    overall, proofs, phases, payloads = [], [], [], []
    mib = 2**20
    for server in ('n8192', 'n65536'):
        for profile in ('b8', 'b16'):
            sources = sorted((root / server / profile).glob('setup-*/summary.json'))
            if not sources:
                continue
            setups = [json.loads(src.read_text()) for src in sources]
            requests = [request for setup in setups for request in setup['requests']]
            correct = sum(request['correct_coefficients'] for request in requests)
            expected = sum(setup['total_coefficients'] for setup in setups)
            if correct != expected or not requests:
                raise SystemExit(f'Incomplete or incorrect run: {server}/{profile}')
            peaks = []
            for src in sources:
                log = src.parent.with_suffix('.log').read_text()
                match = re.search(r'observed group peak RSS=([\d.]+) MiB; exit=0', log)
                if not match:
                    raise SystemExit(f'Missing guard peak for {src.parent}')
                peaks.append(float(match[1]))
            setup_payloads = [setup['setup_payloads'] for setup in setups]
            online_payloads = [request['payloads'] for request in requests]
            payload_totals = [
                display([sum(item['bytes'] for item in row.values()) for row in entries], 1 / mib)
                for entries in (setup_payloads, online_payloads)
            ]
            label = [server[1:], profile.upper()]
            overall.append(label + [
                'Toy' if server == 'n8192' else 'MATZOV', len(setups), len(requests), f'{correct}/{expected}',
                display([s['setup_seconds'] for s in setups]),
                display([s['server_keygen_seconds'] for s in setups]),
                display([r['seconds'] for r in requests]),
                display([s['setup_seconds'] + s['requests'][0]['seconds'] for s in setups]),
                display([r['server_evaluation_seconds'] for r in requests]),
                *(f"{max(r[key][metric] for r in requests):.6g}" for key in ('before_flooding', 'after_flooding') for metric in ('max_abs_digit', 'rmse_digit')),
                *payload_totals,
                f'{max(peaks)/1024:.3f}',
            ])
            measured = [proof for row in setups + requests for proof in row['proofs']]
            for algorithm in ('kg', 'enc', 'dec'):
                for party in (0, 1):
                    rows = [p for p in measured if (p['algorithm'], p['party']) == (algorithm, party)]
                    wanted = len(setups) if algorithm == 'kg' else len(requests)
                    if len(rows) != wanted:
                        raise SystemExit(f'Missing {algorithm} proof for {server}/{profile}/party{party}')
                    proofs.append(label + [party, algorithm.upper(), len(rows),
                        display([p['prover']['prover_seconds'] for p in rows]),
                        display([p['verifier']['preprocessing_seconds'] for p in rows], 1000),
                        display([p['verifier']['verification_seconds'] for p in rows], 1000),
                        display([p['proof_bytes'] for p in rows], 1/1024),
                    ])
            for name in sorted(requests[0]['server_stages_seconds']):
                phases.append(label + [name, display([r['server_stages_seconds'][name] for r in requests])])
            for phase, entries in (('setup', setup_payloads), ('online', online_payloads)):
                for key in sorted(entries[0]):
                    payloads.append(label + [phase, key, display([row[key]['messages'] for row in entries]), display([row[key]['bytes'] for row in entries])])
    if not overall:
        raise SystemExit('No completed E2E profiles found.')
    tables = [
        ('End-to-end', 'comparison', ['Server N', 'FRI', 'Server security basis', 'Setups', 'Requests', 'Correct digits', 'Setup (s)', 'Server keys and evaluator (s)', 'Online (s)', 'Setup + first measured request (s)', 'Server evaluation (s)', 'Before flooding max error', 'Before flooding worst RMSE', 'After flooding max error', 'After flooding worst RMSE', 'Setup payload (MiB)', 'Online payload (MiB)', 'Peak group RSS (GiB)'], overall),
        ('Proofs', 'proofs', ['Server N', 'FRI', 'Party', 'Proof', 'Samples', 'Prover (s)', 'Verifier public preprocessing (ms)', 'Verification (ms)', 'Size (KiB)'], proofs),
        ('Server phases', 'server_phases', ['Server N', 'FRI', 'Phase', 'Total per request (s)'], phases),
        ('Communication', 'communication', ['Server N', 'FRI', 'Phase', 'Direction / message', 'Message count', 'Payload bytes'], payloads),
    ]
    notes = ('Timings, proof sizes, and payloads are median (IQR). Errors are in digit units before rounding. '
             'The table shows maximum absolute error and the largest request RMSE. Peak RSS is sampled for each whole process group. '
             'The online timer includes local orchestration. Payloads count application messages, including one copy per recipient, and exclude framing and network transport. '
             'The N=65536 estimates apply to the pinned MATZOV model. The N=8192 group uses toy server parameters.')
    text = [notes]
    for title, filename, fields, rows in tables:
        text += [f'## {title}', write_table(root, filename, fields, rows)]
    (root / 'comparison.md').write_text('\n\n'.join(text) + '\n')


# Dispatches machine recording, parameter validation, or result summarization.
def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--machine':
        machine(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == '--check-preset':
        check_preset(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 3 and sys.argv[1] == '--e2e':
        summarize_e2e(sys.argv[2])
    elif len(sys.argv) == 2:
        summarize(sys.argv[1])
    else:
        raise SystemExit('Usage: summarize.py [--e2e] RESULTS_DIR | --machine PATH | --check-preset PARAMETERS MANIFEST')


if __name__ == '__main__':
    main()
