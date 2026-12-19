"""Source classification, threshold arithmetic and the combined Java coverage writer.

hosted-combined-report.py collects one CI run's execution data and writes its report
with write_combined. This module has no command of its own.
"""
from decimal import Decimal, ROUND_HALF_UP
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


# The hosted report reaches both collection modules through this one.
javaexec = module('javaexec_collection', HERE / 'javaexec-coverage.py')
integration = module('integration_collection', HERE.parent / 'integration/integration_coverage.py')
def counters(node):
    result = {metric: {'covered': 0, 'missed': 0} for metric in ('LINE', 'BRANCH')}
    seen = set()
    for row in node.findall('counter'):
        metric = row.get('type')
        if metric not in result:
            continue
        if metric in seen:
            raise ValueError('duplicate coverage counter')
        seen.add(metric)
        values = [row.get(key, '') for key in ('covered', 'missed')]
        if any(not re.fullmatch(r'0|[1-9][0-9]{0,9}', value) for value in values):
            raise ValueError('invalid coverage counter')
        result[metric] = dict(zip(('covered', 'missed'), map(int, values)))
    return result


def add(values):
    result = {metric: {'covered': 0, 'missed': 0} for metric in ('LINE', 'BRANCH')}
    for value in values:
        for metric in result:
            for key in result[metric]:
                result[metric][key] += value[metric][key]
    return result


def assessed(values, target):
    result = {}
    for metric, counter in values.items():
        total = sum(counter.values())
        threshold = None if target is None else target[metric.lower()]
        percent = None if not total else str((Decimal(counter['covered']) * 100 / total)
            .quantize(Decimal('0.1'), rounding=ROUND_HALF_UP))
        result[metric] = {**counter, 'percent': percent, 'target': threshold,
            'targetMet': None if not total or threshold is None else counter['covered'] * 100 >= total * threshold}
    return result


def inventory(path, sources):
    value = javaexec.read(path)
    groups = value.get('groups', {})
    if value.get('schema') != 1 or set(groups) != {
            'binaryAndLocationCorrectness', 'fileTransactionsAndValidation', 'remainingProduction'}:
        raise ValueError('invalid critical source inventory')
    names = [name for group in groups.values() for name in group]
    if len(names) != len(set(names)) or set(names) != sources:
        raise ValueError('critical inventory must classify every production source exactly once')
    if (value['targets']['overall'] != {'line': 85, 'branch': 80}
            or value['targets']['eachCriticalGroup'] != {'line': 95, 'branch': 90}):
        raise ValueError('coverage targets differ from the accepted milestone')
    return value


def write_combined(args, jar, rows, origins, *, cohort):
    # Classify the complete source inventory before exposing any combined counters.
    source_names = {path.relative_to(args.sources).as_posix() for path in args.sources.rglob('*.java')}
    classification = inventory(args.inventory, source_names)
    args.output.mkdir(parents=True, exist_ok=False)
    summary = {'schema': 1, 'status': 'INCOMPLETE', 'scope': 'Combined Java from one CI commit and run',
        'hostedAcceptance': False, 'origins': origins, 'productionJarSha256': javaexec.digest(jar),
        'inventorySha256': javaexec.digest(args.inventory), 'nativeCMeasured': False, 'cohort': cohort}
    javaexec.save(args.output / 'summary.json', summary)
    manifest = args.output / 'sessions.tsv'
    lines, hashes = [], {}
    for layer, session, path in rows:
        fields = (layer, session, str(path.resolve(strict=True)))
        if any(any(character in field for character in '\t\r\n') for field in fields):
            raise ValueError('invalid session manifest field')
        if fields[2] in hashes:
            raise ValueError('duplicate execution path')
        hashes[fields[2]] = javaexec.digest(path)
        lines.append('\t'.join(fields) + '\n')
    manifest.write_text(''.join(lines))
    command = [str(args.java), '-cp', args.jacoco_classpath.read_text().strip(),
        str(HERE / 'ReportCombinedCoverage.java'), str(jar), str(args.javaexec / 'test-classes.jar'),
        str(manifest), str(args.sources), str(args.output / 'xml')]
    with (args.output / 'verification.log').open('w') as log:
        subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=240)
    if (javaexec.digest(jar) != summary['productionJarSha256']
            or any(javaexec.digest(path) != digest for path, digest in hashes.items())):
        raise ValueError('execution data changed while reporting')
    layers = {}
    population = None
    for layer in ('javaexec', 'headless', 'native-java', 'windows', 'combined'):
        xml = args.output / 'xml' / (layer + '.xml')
        document = ET.parse(xml).getroot()
        sources = {package.get('name') + '/' + source.get('name'): counters(source)
            for package in document.findall('package') for source in package.findall('sourcefile')}
        if set(sources) != source_names or add(sources.values()) != counters(document):
            raise ValueError('report does not retain the full production source denominator')
        counts = {name: {metric: sum(value.values()) for metric, value in item.items()}
            for name, item in sources.items()}
        if population is not None and counts != population:
            raise ValueError('coverage populations differ between layers')
        population = counts
        layers[layer] = {'counters': counters(document), 'sources': sources,
            'productionClasses': len(document.findall('./package/class')), 'xmlSha256': javaexec.digest(xml)}
    groups = {}
    for group, names in classification['groups'].items():
        target = None if group == 'remainingProduction' else classification['targets']['eachCriticalGroup']
        groups[group] = {'sources': len(names),
            'metrics': assessed(add(layers['combined']['sources'][name] for name in names), target)}
    summary.update(status='VERIFIED_HOSTED_MEASUREMENT', sessions=len(rows), layers=layers, groups=groups,
        overall=assessed(layers['combined']['counters'], classification['targets']['overall']))
    javaexec.save(args.output / 'summary.json', summary)
    print(json.dumps({key: summary[key] for key in ('status', 'hostedAcceptance', 'sessions', 'overall', 'groups')}))
    return summary

