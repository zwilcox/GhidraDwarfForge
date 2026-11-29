"""Require real retry/validator evidence for the isolated producer fault suite."""
import re


MODES = ('elf-magic', 'elf-machine', 'empty-functions', 'cancel-export', 'unit-cancel-emit', 'unit-cancel-reference',
    'unit-reference', 'unit-offset', 'unit-section', 'source-write', 'pre-publish')
SOURCES = {'src/test/integration/producer-failures.py',
    'src/test/java/ghidradwarfforge/nativeapi/ProducerFailureProbe.java',
    'src/test/integration/check-dwarfdump.py', 'src/test/integration/integration_coverage.py'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def hash_value(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def oracle(record, evidence):
    require(record.get('suite') == 'producer-failures' and record.get('layer') == 'native-java'
        and record.get('host') == 'posix' and evidence.get('host') == 'linux'
        and evidence.get('target') == 'x86_64' and evidence.get('status') == 'PASS_ISOLATED_PRODUCER_FAILURES',
        'producer failure coverage requires its isolated Linux/x86-64 profile')
    require(evidence.get('producer') == 'GhidraDwarfForge Java DWARF 5'
        and hash_value(evidence.get('productionJarSha256'))
        and evidence['productionJarSha256'] == record.get('productionJarSha256')
        and hash_value(evidence.get('inputSha256')), 'producer failure build identity differs')
    harnesses = evidence.get('harnessSha256')
    require(isinstance(harnesses, dict) and set(harnesses) == SOURCES
        and all(hash_value(value) for value in harnesses.values()), 'producer failure harness inventory is incomplete')
    protected = evidence.get('protected')
    require(isinstance(protected, dict) and len(protected) == 2
        and all(isinstance(path, str) and path and hash_value(value) for path, value in protected.items())
        and sorted(protected.values()) == sorted((evidence['productionJarSha256'], evidence['inputSha256'])),
        'producer failure coverage lacks protected input and JAR identities')
    require([row.get('label') for row in record.get('sessions', [])] == list(MODES)
        and not record.get('unmeasuredForcedHalts'), 'producer failure coverage lacks its complete measured session sequence')
    controls = evidence.get('controls')
    require(isinstance(controls, list) and all(isinstance(row, dict) for row in controls)
        and [row.get('mode') for row in controls] == list(MODES), 'producer failure controls are missing or reordered')
    for row in controls:
        require(type(row.get('faults')) is int and row['faults'] == 2,
            'producer failure did not prove both rejection paths')
        require(all(row.get(key) is True for key in ('existingPreserved', 'absentPreserved', 'retryIdentical'))
            and row.get('validators') == ['readelf', 'llvm', 'strict'] and row.get('gdb') == 'PASS'
            and hash_value(row.get('sidecarSha256')) and hash_value(row.get('sourceSha256')),
            'producer failure lacks preservation or independently validated retry')
    return 'linux', 'x86_64'


def cohort(cases):
    require(cases == [('linux', 'x86_64')], 'producer failure coverage requires one complete isolated suite')
