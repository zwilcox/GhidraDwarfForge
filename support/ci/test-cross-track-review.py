#!/usr/bin/env python3
import contextlib
import importlib.util
import io
from operator import itemgetter
from pathlib import Path
import subprocess
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location('gate', Path(__file__).with_name('cross-track-review.py'))
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)
HEAD = '80d27eff66da0a0f1ee0e1cec03b706fca0bd3ea'
OLD = '52d0e7946566ad999f7975da30f9b6a287a11b8e'
# A different commit whose ten-digit prefix, the length the bot's receipts show, matches HEAD's.
TWIN = HEAD[:10] + '0123456789abcdef0123456789abcd'
BOT_CLEAN = ("<!-- codex-review-receipt:v1 -->\n\nCodex Review: Didn't find any major issues. Hooray!\n\n"
    "**Reviewed commit:** `{}`\n")
BOT_SECURITY = ("<!-- codex-review-receipt:v1 -->\n\n### 🛡️ Codex Security Review · _Automatically triggered_\n\n"
    "Here are some automated security review suggestions for this pull request.\n\n**Reviewed commit:** `{}`\n")
BOT_SUGGESTIONS = ("<!-- codex-review-receipt:v1 -->\n\n### 💡 Codex Review\n\nHere are some automated review "
    "suggestions for this pull request.\n\n**Reviewed commit:** `{}`\n")


def evaluate(pull_request, comments, reviews, files=()):
    return gate.evaluate(pull_request, comments, reviews, 'zwilcox', files=files)


def pull(body='Fixes #262.\n\nTrack: A\n', base='main'):
    return {'head': {'sha': HEAD}, 'base': {'ref': base}, 'body': body}


def comment(number, body, minute, user='zwilcox', association='OWNER'):
    return {'id': number, 'body': body, 'created_at': f'2026-12-06T20:{minute:02d}:00Z', 'user': {'login': user},
        'author_association': association, 'html_url': f'https://example.invalid/comment/{number}'}


def bot_comment(number, commit, minute, digits=40):
    """A clean receipt naming the commit's first `digits` hex digits. The bot's own receipts show ten."""
    return comment(number, BOT_CLEAN.format(commit[:digits]), minute, user=gate.BOT, association='NONE')


def bot_review(number, commit, minute, body=BOT_SUGGESTIONS, state='COMMENTED'):
    return {'id': number, 'body': body.format(commit[:10]), 'commit_id': commit, 'state': state,
        'submitted_at': f'2026-12-06T20:{minute:02d}:00Z', 'user': {'login': gate.BOT},
        'html_url': f'https://example.invalid/review/{number}'}


def bot_summary(number, commit, created, updated, status='completed', findings=False, code_review=True,
        security=None, security_commit=None):
    """The bot's summary. security: None (finished, nothing found), 'running' or 'findings'."""
    import json
    review = {'commit_sha': commit, 'has_any_findings': findings, 'has_unresolved_findings': findings, 'status': status}
    found = True if security == 'findings' else None
    state = {'security_review': {'commit_sha': security_commit or commit, 'has_any_findings': found,
        'has_unresolved_findings': found, 'status': 'running' if security == 'running' else 'completed'}}
    if code_review:
        state['code_review'] = review
    body = ('<!-- codex-pull-request-review-summary -->\n'
        f'<!-- codex-review-state:v1 {json.dumps(state)} -->\n<details>\n<summary><strong>Codex Review Summary</strong>')
    result = comment(number, body, created, user=gate.BOT, association='NONE')
    result['updated_at'] = f'2026-12-06T20:{updated:02d}:00Z'
    return result


def approval(number, minute, track='B', agent='Codex', sha=HEAD, verdict='approves'):
    return comment(number, f'**Track {track} ({agent}) {verdict} `{sha}`.**\n\nChecked the driver and tests.', minute)


class RunTests(unittest.TestCase):
    def test_a_head_that_fails_does_not_stop_the_others(self):
        pulls = [{'number': number, 'state': 'open', 'head': {'sha': sha}}
            for number, sha in ((5, OLD), (7, HEAD), (9, TWIN))]
        recorded = []

        def record(options, base, head, numbers, bases=None):
            if head == OLD:
                raise subprocess.CalledProcessError(1, ['gh'], stderr='HTTP 422: too many statuses')
            recorded.append((head, numbers))

        errors = io.StringIO()
        with mock.patch.object(gate, 'listing', return_value=pulls), mock.patch.object(gate, 'record', record), \
                mock.patch('sys.argv', ['gate', '--repo', 'o/r', '--agent-login', 'zwilcox']), \
                contextlib.redirect_stderr(errors):
            self.assertEqual(1, gate.main())
        self.assertEqual([(HEAD, [7]), (TWIN, [9])], recorded)
        self.assertIn(f'#5 at {OLD}: HTTP 422: too many statuses', errors.getvalue())
        with mock.patch.object(gate, 'listing', return_value=pulls[1:]), mock.patch.object(gate, 'record', record), \
                mock.patch('sys.argv', ['gate', '--repo', 'o/r', '--agent-login', 'zwilcox']):
            self.assertEqual(0, gate.main())


def github_expression(expression, github, **contexts):
    """Evaluates a GitHub Actions expression of the kinds the gate's workflow uses."""
    import json
    import re
    text = ' '.join(expression.split())
    if '${{' in text and not (text.startswith('${{') and text.endswith('}}') and text.count('${{') == 1):
        # A string with expressions in it.
        return re.sub(r'\$\{\{(.*?)\}\}', lambda match: str(github_expression(match.group(1), github, **contexts)), text)
    contexts['github'] = github
    if text.startswith('${{'):
        text = text[3:-2]
    code = []
    for index, part in enumerate(re.split(r"('(?:[^']|'')*')", text)):
        if index % 2:
            code.append(repr(part[1:-1].replace("''", "'")))
            continue
        part = re.sub(r'\b(fromJSON|contains|format)\(', r'_\1(', part)
        part = re.sub(r'\b(github|matrix|inputs|needs)((?:\.[A-Za-z_][\w-]*|\[\d+\])*)',
            lambda match: f'_get({match.group(1)!r}, {match.group(2)!r})', part)
        code.append(re.sub(r'!(?!=)', ' not ', part.replace('&&', ' and ').replace('||', ' or ')))

    def get(root, path):
        node = contexts.get(root, {})
        for name in re.findall(r'[A-Za-z_][\w-]*|\d+', path):
            if isinstance(node, list):
                node = node[int(name)] if name.isdigit() and int(name) < len(node) else None
            else:
                node = node.get(name) if isinstance(node, dict) else None
        return node

    functions = {'_get': get, '_fromJSON': json.loads, '_format': lambda text, *values: text.format(*values),
        '_contains': lambda items, item: item is not None and any(str(each).lower() == str(item).lower()
            for each in items)}
    return eval(''.join(code), {'__builtins__': {}}, functions)


class HeadTests(unittest.TestCase):
    PULLS = [{'number': number, 'state': 'open', 'head': {'sha': sha}} for number, sha in ((5, OLD), (7, HEAD), (9, TWIN))]

    def run_gate(self, *arguments):
        recorded = []
        output = io.StringIO()
        with mock.patch.object(gate, 'listing', return_value=self.PULLS), \
                mock.patch.object(gate, 'record', lambda options, base, head, numbers, bases=None: recorded.append((head, numbers))), \
                mock.patch('sys.argv', ['gate', '--repo', 'o/r', '--agent-login', 'zwilcox', *arguments]), \
                contextlib.redirect_stdout(output):
            self.assertEqual(0, gate.main())
        return recorded, output.getvalue()

    def test_head_evaluates_only_that_head(self):
        self.assertEqual(([(HEAD, [7])], ''), self.run_gate('--head', HEAD))
        self.assertEqual([(OLD, [5]), (HEAD, [7]), (TWIN, [9])], self.run_gate()[0])
        recorded, output = self.run_gate('--head', 'f' * 40)
        self.assertEqual([], recorded)
        self.assertIn('No open pull request has head', output)

    def test_record_learns_each_pull_requests_base(self):
        pulls = [dict(item, base={'ref': ref}) for item, ref in zip(self.PULLS, ('main', 'feature', 'main'))]
        seen = []
        with mock.patch.object(gate, 'listing', return_value=pulls), \
                mock.patch.object(gate, 'record', lambda options, base, head, numbers, bases=None: seen.append(bases)), \
                mock.patch('sys.argv', ['gate', '--repo', 'o/r', '--agent-login', 'zwilcox', '--head', HEAD]):
            self.assertEqual(0, gate.main())
        self.assertEqual([{5: 'main', 7: 'feature', 9: 'main'}], seen)

    def test_head_takes_only_a_full_commit_id(self):
        for text in (HEAD[:10], HEAD.upper(), HEAD + '0', ''):
            with self.subTest(head=text), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.run_gate('--head', text)

    def test_a_head_shared_by_too_many_pull_requests_fails_unread(self):
        options = mock.Mock(agent_login='zwilcox', repo='o/r', writer=gate.WRITER, dry_run=True, branch='main')
        paths = []

        def listing(path):
            paths.append(path)
            return []

        output = io.StringIO()
        numbers = list(range(10, 11 + gate.SHARED_LIMIT))
        with mock.patch.object(gate, 'api', side_effect=AssertionError('read a pull request')), \
                mock.patch.object(gate, 'listing', side_effect=listing), contextlib.redirect_stdout(output):
            gate.record(options, 'repos/o/r', HEAD, numbers)
        status = gate.json.loads(output.getvalue())
        self.assertEqual(('failure', numbers), (status['state'], status['pull_requests']))
        self.assertIn(f'More than {gate.SHARED_LIMIT} open pull requests share this head', status['description'])
        self.assertTrue(status['target'].endswith('/o/r/pull/10'))
        self.assertEqual([f'repos/o/r/commits/{HEAD}/statuses?per_page=100'], paths)
        # Only the pull requests that decide the head count: those into main, when there are any.
        read = []

        def fetch(path):
            read.append(path)
            return gate.json.dumps(dict(pull(), number=int(path.rsplit('/', 1)[1]), state='open'))

        bases = dict.fromkeys(numbers, 'feature') | {numbers[1]: 'main', numbers[3]: 'main'}
        output = io.StringIO()
        with mock.patch.object(gate, 'api', side_effect=fetch), mock.patch.object(gate, 'listing', return_value=[]), \
                contextlib.redirect_stdout(output):
            gate.record(options, 'repos/o/r', HEAD, numbers, bases)
        self.assertEqual([f'repos/o/r/pulls/{numbers[1]}', f'repos/o/r/pulls/{numbers[3]}'], read)
        self.assertEqual(('pending', [numbers[1], numbers[3]]),
            itemgetter('state', 'pull_requests')(gate.json.loads(output.getvalue())))
        # With none into main, they all decide, so the limit counts them all.
        output = io.StringIO()
        with mock.patch.object(gate, 'api', side_effect=AssertionError('read a pull request')), \
                mock.patch.object(gate, 'listing', return_value=[]), contextlib.redirect_stdout(output):
            gate.record(options, 'repos/o/r', HEAD, numbers, dict.fromkeys(numbers, 'feature'))
        self.assertEqual('failure', gate.json.loads(output.getvalue())['state'])
        # At the limit, each pull request is read.
        with mock.patch.object(gate, 'api', side_effect=RuntimeError('read')), mock.patch.object(gate, 'listing',
                return_value=[]), contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(RuntimeError, 'read'):
            gate.record(options, 'repos/o/r', HEAD, numbers[:gate.SHARED_LIMIT])


class ListHeadsTests(unittest.TestCase):
    def run_gate(self, *arguments, pulls=HeadTests.PULLS, pull=None):
        output, errors, calls = io.StringIO(), io.StringIO(), []

        def api(*args):
            calls.append(args)
            return gate.json.dumps(pull)

        with mock.patch.object(gate, 'listing', return_value=pulls), mock.patch.object(gate, 'api', side_effect=api), \
                mock.patch.object(gate, 'record', side_effect=AssertionError('recorded a status')), \
                mock.patch('sys.argv', ['gate', '--repo', 'o/r', '--agent-login', 'zwilcox', '--list-heads', *arguments]), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            self.assertEqual(0, gate.main())
        return output.getvalue(), calls, errors.getvalue()

    def test_lists_the_heads_an_event_concerns_and_records_nothing(self):
        shared = HeadTests.PULLS + [{'number': 11, 'state': 'open', 'head': {'sha': HEAD}}]
        self.assertEqual((f'heads=["{OLD}", "{HEAD}", "{TWIN}"]\n', [], ''), self.run_gate(pulls=shared))
        self.assertEqual((f'heads=["{OLD}"]\n', [], ''), self.run_gate('--head', OLD))
        output, calls, _ = self.run_gate('--pull-request', '9', pull={'state': 'open', 'head': {'sha': TWIN}})
        self.assertEqual((f'heads=["{TWIN}"]\n', [('repos/o/r/pulls/9',)]), (output, calls))
        self.assertEqual('heads=[]\n', self.run_gate('--pull-request', '9', pull={'state': 'closed', 'head': {'sha': TWIN}})[0])

    def test_short_of_quota_lists_no_heads(self):
        quota = lambda remaining: gate.json.dumps({'resources': {'core': {'limit': 5000, 'remaining': remaining}}})
        for remaining, expected in ((2499, 'heads=[]\n'), (2500, f'heads=["{HEAD}"]\n')):
            out = io.StringIO()
            with mock.patch.object(gate, 'api', return_value=quota(remaining)) as api, \
                    mock.patch.object(gate, 'listing', side_effect=AssertionError('listed pull requests')), \
                    mock.patch.object(gate, 'record', side_effect=AssertionError('recorded a status')), \
                    mock.patch('sys.argv', ['gate', '--repo', 'o/r', '--agent-login', 'zwilcox', '--list-heads',
                        '--reserve', '0.5', '--head', HEAD]), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(0, gate.main())
            with self.subTest(remaining=remaining):
                self.assertEqual(expected, out.getvalue())
                self.assertEqual([mock.call('rate_limit')], api.call_args_list)

    def test_lists_no_more_heads_than_a_matrix_runs(self):
        pulls = [{'number': number, 'state': 'open', 'head': {'sha': f'{number:040x}'}} for number in range(300)]
        output, _, errors = self.run_gate(pulls=pulls)
        self.assertEqual([f'{number:040x}' for number in range(gate.MATRIX_LIMIT)], gate.json.loads(output[len('heads='):]))
        self.assertIn(f'300 open heads; evaluating the first {gate.MATRIX_LIMIT}', errors)


class ReserveTests(unittest.TestCase):
    def run_gate(self, remaining, *arguments):
        recorded, errors = [], io.StringIO()
        quota = gate.json.dumps({'resources': {'core': {'limit': 5000, 'remaining': remaining}}})
        with mock.patch.object(gate, 'api', return_value=quota) as api, \
                mock.patch.object(gate, 'listing', return_value=HeadTests.PULLS), \
                mock.patch.object(gate, 'record', lambda options, base, head, numbers, bases=None: recorded.append(head)), \
                mock.patch('sys.argv', ['gate', '--repo', 'o/r', '--agent-login', 'zwilcox', '--head', HEAD, *arguments]), \
                contextlib.redirect_stderr(errors):
            self.assertEqual(0, gate.main())
        return recorded, errors.getvalue(), api.call_args_list

    def test_other_peoples_events_leave_half_the_quota(self):
        self.assertEqual([HEAD], self.run_gate(2500, '--reserve', '0.5')[0])
        recorded, errors, calls = self.run_gate(2499, '--reserve', '0.5')
        self.assertEqual(([], [mock.call('rate_limit')]), (recorded, calls))
        self.assertIn('2499 of 5000 API calls left', errors)
        # Without a reserve, the quota isn't read.
        self.assertEqual(([HEAD], []), self.run_gate(0, '--reserve', '0')[::2])
        self.assertEqual(([HEAD], []), self.run_gate(0)[::2])


class WorkflowTests(unittest.TestCase):
    PATH = Path(__file__).resolve().parents[2] / '.github' / 'workflows' / 'cross-track-review.yml'

    def workflow(self):
        import yaml
        return yaml.safe_load(self.PATH.read_text(encoding='utf-8'))

    def test_status_writes_for_one_head_take_turns(self):
        workflow = self.workflow()
        self.assertEqual({}, workflow['permissions'])
        self.assertNotIn('concurrency', workflow)
        self.assertEqual({'pull_request_target', 'issue_comment', 'workflow_run', 'schedule', 'workflow_dispatch'},
            set(workflow[True]))
        find, evaluate = workflow['jobs']['find-heads'], workflow['jobs']['evaluate-reviews']
        self.assertEqual({'find-heads', 'evaluate-reviews'}, set(workflow['jobs']))
        # Listing heads writes nothing, so it needs no group.
        self.assertNotIn('statuses', find['permissions'])
        self.assertNotIn('concurrency', find)
        self.assertIn('--list-heads', find['steps'][-1]['run'])
        # Every run that writes a head's status does it in that head's group, from main's script.
        self.assertEqual('write', evaluate['permissions']['statuses'])
        self.assertEqual('find-heads', evaluate['needs'])
        self.assertEqual('${{ fromJSON(needs.find-heads.outputs.heads) }}', evaluate['strategy']['matrix']['head'])
        self.assertIs(False, evaluate['concurrency']['cancel-in-progress'])
        group = evaluate['concurrency']['group']
        self.assertEqual(f'cross-track-review-{HEAD}', github_expression(group, {}, matrix={'head': HEAD}))
        # Each head keeps its own pending run, so queued work for one never discards another's.
        self.assertEqual(f'cross-track-review-{TWIN}', github_expression(group, {}, matrix={'head': TWIN}))
        step = evaluate['steps'][-1]
        self.assertEqual('${{ matrix.head }}', step['env']['HEAD_SHA'])
        self.assertIn('--head "$HEAD_SHA"', step['run'])
        self.assertNotIn('--list-heads', step['run'])
        # GitHub replaces a group's queued job with a newer one, so every job that joins must run the
        # same evaluation, whatever its event: nothing in it may depend on the event.
        self.assertEqual({'GH_TOKEN', 'WRITER', 'AGENT_LOGIN', 'HEAD_SHA'}, set(step['env']))
        self.assertNotIn('--reserve', step['run'])
        for each in evaluate['steps']:
            # The default branch is the same for every event.
            text = gate.json.dumps(each).replace('github.event.repository.default_branch', 'main')
            self.assertNotIn('github.event', text)
        # An event short of quota lists no heads, so no job joins a group to replace a queued one.
        self.assertFalse(github_expression(evaluate['if'], {}, needs={'find-heads': {'outputs': {'heads': '[]'}}}))
        self.assertTrue(github_expression(evaluate['if'], {},
            needs={'find-heads': {'outputs': {'heads': f'["{HEAD}"]'}}}))
        for job in workflow['jobs'].values():
            for each in job['steps']:
                if 'cross-track-review.py' in each.get('run', '') and '--list-heads' not in each['run']:
                    self.assertIs(evaluate, job)
        self.assertEqual("needs.find-heads.outputs.heads != '[]'", evaluate['if'])

    def test_every_trusted_login_list_names_the_agents_and_the_bot(self):
        import json
        import re
        workflow = self.workflow()
        agent = workflow['jobs']['evaluate-reviews']['steps'][-1]['env']['AGENT_LOGIN']
        self.assertEqual(agent, workflow['jobs']['find-heads']['steps'][-1]['env']['AGENT_LOGIN'])
        lists = re.findall(r"fromJSON\('(\[[^']*\])'\)", self.PATH.read_text(encoding='utf-8'))
        self.assertEqual([[agent, gate.BOT]] * 4, [json.loads(found) for found in lists])

    def test_who_starts_an_evaluation_of_which_heads(self):
        workflow = self.workflow()
        find = workflow['jobs']['find-heads']
        listed = find['steps'][-1]['env']
        reserve = listed['RESERVE']
        self.assertIn('--reserve "$RESERVE"', find['steps'][-1]['run'])
        stranger, agent = 'someone', 'zwilcox'
        pull_request = {'number': 7, 'head': {'sha': HEAD}}

        def comment(user, on_pull_request=True):
            issue = {'number': 7, 'pull_request': {'url': 'u'}} if on_pull_request else {'number': 7}
            return 'issue_comment', {'action': 'created', 'issue': issue, 'comment': {'user': {'login': user}}}

        def handoff(user, event='pull_request_review', pulls=({'number': 7, 'head': {'sha': HEAD}},)):
            return 'workflow_run', {'workflow_run': {'event': event, 'triggering_actor': {'login': user},
                'pull_requests': list(pulls), 'head_sha': OLD}}

        def changed(user, action='edited', **changes):
            return 'pull_request_target', {'action': action, 'sender': {'login': user}, 'pull_request': pull_request,
                'changes': {name: {'from': 'old'} for name in changes}}

        every, skipped = ('', ''), None
        # (event, inputs, the head and pull request it lists from, or None when nothing runs, quota reserve)
        cases = [
            (('schedule', {}), {}, every, '0'),
            (('workflow_dispatch', {}), {'head': ''}, every, '0'),
            (('workflow_dispatch', {}), {'head': OLD}, (OLD, ''), '0'),
            (comment(agent), {}, ('', 7), '0'),
            (comment(gate.BOT), {}, ('', 7), '0'),
            (comment(stranger), {}, skipped, None),
            (comment(agent, on_pull_request=False), {}, skipped, None),
            (handoff(gate.BOT), {}, (HEAD, ''), '0'),
            (handoff(agent), {}, (HEAD, ''), '0'),
            # A hand-off from a fork names no pull request, only the reviewed commit.
            (handoff(agent, pulls=()), {}, (OLD, ''), '0'),
            (handoff(stranger), {}, skipped, None),
            (handoff(agent, event='pull_request'), {}, skipped, None),
            (changed(agent, 'synchronize'), {}, (HEAD, ''), '0'),
            (changed(agent, 'opened'), {}, (HEAD, ''), '0'),
            (changed(agent, title=True), {}, (HEAD, ''), '0'),
            (changed(stranger, title=True), {}, skipped, None),
            # Someone else's new base or description can change the verdict of a green head, and
            # so can a pull request that joins or leaves the set sharing a head.
            (changed(stranger, 'opened'), {}, (HEAD, ''), '0.5'),
            (changed(stranger, 'reopened'), {}, (HEAD, ''), '0.5'),
            (changed(stranger, 'synchronize'), {}, (HEAD, ''), '0.5'),
            (changed(stranger, 'closed'), {}, (HEAD, ''), '0.5'),
            (changed(stranger, 'ready_for_review'), {}, (HEAD, ''), '0.5'),
            (changed(stranger, base=True), {}, (HEAD, ''), '0.5'),
            (changed(stranger, body=True), {}, (HEAD, ''), '0.5'),
            (changed(stranger, title=True, body=True), {}, (HEAD, ''), '0.5'),
        ]
        for (name, payload), inputs, scope, share in cases:
            github = {'event_name': name, 'run_id': 42, 'event': payload}
            with self.subTest(event=name, payload=payload, inputs=inputs):
                self.assertEqual(scope is not None, bool(github_expression(find['if'], github, inputs=inputs)))
                if scope is not None:
                    self.assertEqual(scope, (github_expression(listed['HEAD_SHA'], github, inputs=inputs) or '',
                        github_expression(listed['PULL_REQUEST'], github, inputs=inputs) or ''))
                    self.assertEqual(share, github_expression(reserve, github, inputs=inputs))


class AuthorTrackTests(unittest.TestCase):
    def test_reads_one_track_line(self):
        self.assertEqual('A', gate.author_track('Summary\n\nTrack: A\n'))
        self.assertEqual('B', gate.author_track('Track: B'))

    def test_accepts_crlf_descriptions(self):
        self.assertEqual('A', gate.author_track('Summary\r\n\r\nTrack: A\r\n'))
        self.assertEqual('B', gate.author_track('Track: B\r'))

    def test_rejects_missing_or_conflicting_lines(self):
        for body in (None, '', 'Track A (Claude) wrote this', 'Track: C', 'Track: A\nTrack: B', 'Track: a'):
            with self.subTest(body=body):
                self.assertIsNone(gate.author_track(body))

    def test_missing_track_fails_the_gate(self):
        status = evaluate(pull('No track here'), [approval(1, 1), bot_comment(2, HEAD, 2)], [])
        self.assertEqual('failure', status['state'])
        self.assertIn('Track: A', status['description'])


class DecisionTests(unittest.TestCase):
    def test_reads_bold_approval_and_change_request(self):
        self.assertEqual(('B', 'approves', HEAD), gate.decision(f'**Track B (Codex) approves {HEAD}** after review'))
        self.assertEqual(('B', 'requests changes', OLD),
            gate.decision(f'**Track B (Codex) requests changes on `{OLD}`.**\n\nThere is one false pass.'))
        self.assertEqual(('A', 'approves', HEAD), gate.decision(f'\n\nTrack A (Claude) approves `{HEAD}`'))

    def test_ignores_decisions_that_are_not_the_first_line(self):
        self.assertIsNone(gate.decision(f'Thanks.\n\nTrack B (Codex) approves {HEAD}'))

    def test_ignores_quoted_or_mislabelled_decisions(self):
        for body in (f'> Track B (Codex) approves {HEAD}', f'Track B (Claude) approves {HEAD}',
                f'Track A (Codex) approves {HEAD}', f'Track B (Codex) approves {HEAD[:12]}',
                f'Track B (Codex) approves {HEAD}0', f'`Track B (Codex) approves {HEAD}`',
                f'**Track A (Claude) to Track B (Codex): #262, new head `{HEAD}` for peer review.**'):
            with self.subTest(body=body):
                self.assertIsNone(gate.decision(body))


class GateTests(unittest.TestCase):
    def test_passes_with_peer_approval_and_clean_bot_review_of_head(self):
        status = evaluate(pull(), [bot_comment(1, HEAD, 1), approval(2, 2)], [])
        self.assertEqual('success', status['state'])
        self.assertEqual('https://example.invalid/comment/2', status['target'])

    def test_waits_for_both_reviews(self):
        status = evaluate(pull(), [], [])
        self.assertEqual('pending', status['state'])
        self.assertEqual('Waiting for Track B (Codex) approval and a clean Codex bot review of 80d27eff',
            status['description'])

    def test_author_cannot_approve_their_own_pull_request(self):
        status = evaluate(pull(), [approval(1, 1, track='A', agent='Claude'), bot_comment(2, HEAD, 2)], [])
        self.assertEqual('pending', status['state'])
        self.assertIn('Track B (Codex) approval', status['description'])

    def test_track_b_pull_request_needs_track_a(self):
        comments = [approval(1, 1), bot_comment(2, HEAD, 2)]
        self.assertEqual('pending', evaluate(pull('Track: B'), comments, [])['state'])
        comments.append(approval(3, 3, track='A', agent='Claude'))
        self.assertEqual('success', evaluate(pull('Track: B'), comments, [])['state'])

    def test_reviews_of_an_earlier_head_do_not_count(self):
        status = evaluate(pull(), [bot_comment(1, OLD, 1), approval(2, 2, sha=OLD)], [])
        self.assertEqual('pending', status['state'])

    def test_change_request_after_approval_fails(self):
        comments = [bot_comment(1, HEAD, 1), approval(2, 2), approval(3, 3, verdict='requests changes on')]
        status = evaluate(pull(), comments, [])
        self.assertEqual('failure', status['state'])
        self.assertEqual('https://example.invalid/comment/3', status['target'])

    def test_decision_edited_after_a_newer_approval_counts_from_its_edit(self):
        edited = approval(1, 1, verdict='requests changes on')
        edited['updated_at'] = '2026-12-06T20:05:00Z'
        status = evaluate(pull(), [edited, approval(2, 2), bot_comment(3, HEAD, 3)], [])
        self.assertEqual('failure', status['state'])
        self.assertEqual('https://example.invalid/comment/1', status['target'])
        self.assertEqual('success', evaluate(pull(), [edited, approval(4, 6), bot_comment(3, HEAD, 3)], [])['state'])

    def test_approval_after_change_request_passes(self):
        comments = [approval(1, 1, verdict='requests changes on'), bot_comment(2, HEAD, 2), approval(3, 3)]
        self.assertEqual('success', evaluate(pull(), comments, [])['state'])

    def test_comments_from_outside_the_repository_do_not_decide(self):
        outsider = dict(approval(1, 1), author_association='CONTRIBUTOR')
        self.assertEqual('pending', evaluate(pull(), [outsider, bot_comment(2, HEAD, 2)], [])['state'])

    def test_only_the_agents_account_decides(self):
        collaborator = dict(approval(1, 1), user={'login': 'vtelleria'}, author_association='COLLABORATOR')
        self.assertEqual('pending', evaluate(pull(), [collaborator, bot_comment(2, HEAD, 2)], [])['state'])
        objection = dict(approval(3, 3, verdict='requests changes on'), user={'login': 'vtelleria'},
            author_association='COLLABORATOR')
        comments = [approval(1, 1), bot_comment(2, HEAD, 2), objection]
        self.assertEqual('success', evaluate(pull(), comments, [])['state'])

    def test_bot_suggestions_after_clean_receipt_fail(self):
        status = evaluate(pull(), [bot_comment(1, HEAD, 1), approval(2, 2)], [bot_review(3, HEAD, 3)])
        self.assertEqual('failure', status['state'])
        self.assertIn('Codex bot suggested changes', status['description'])

    def test_clean_receipt_after_bot_suggestions_passes(self):
        status = evaluate(pull(), [bot_comment(1, HEAD, 5), approval(2, 6)], [bot_review(3, HEAD, 3)])
        self.assertEqual('success', status['state'])

    def test_bot_suggestions_on_an_earlier_head_do_not_count(self):
        status = evaluate(pull(), [bot_comment(1, HEAD, 1), approval(2, 2)], [bot_review(3, OLD, 3)])
        self.assertEqual('success', status['state'])

    def test_dismissed_bot_review_does_not_count(self):
        reviews = [bot_review(3, HEAD, 3, state='DISMISSED')]
        self.assertEqual('success', evaluate(pull(), [bot_comment(1, HEAD, 1), approval(2, 2)], reviews)['state'])

    def test_clean_bot_review_submitted_as_a_review_counts(self):
        reviews = [bot_review(3, HEAD, 3, body=BOT_CLEAN)]
        self.assertEqual('success', evaluate(pull(), [approval(2, 2)], reviews)['state'])

    def test_security_receipt_is_not_a_code_review(self):
        security = comment(1, '<!-- codex-review-receipt:v1 -->\n\n### 🛡️ Codex Security Review\n\nSecurity review '
            f'completed. No security issues were found.\n\n**Reviewed commit:** `{HEAD[:10]}`', 1, user=gate.BOT)
        self.assertEqual('pending', evaluate(pull(), [security, approval(2, 2)], [])['state'])

    def test_completed_summary_without_findings_is_clean(self):
        status = evaluate(pull(), [bot_summary(1, HEAD, 1, 3), approval(2, 2)], [])
        self.assertEqual('success', status['state'])

    def test_completed_summary_with_findings_fails(self):
        status = evaluate(pull(), [bot_summary(1, HEAD, 1, 3, findings=True), approval(2, 2)],
            [bot_review(3, HEAD, 3)])
        self.assertEqual('failure', status['state'])
        self.assertIn('Codex bot suggested changes', status['description'])

    def test_unfinished_or_unrelated_summaries_decide_nothing(self):
        for summary in (bot_summary(1, HEAD, 1, 3, status='running', findings=None),
                bot_summary(1, OLD, 1, 3), bot_summary(1, HEAD, 1, 3, code_review=False),
                dict(bot_summary(1, HEAD, 1, 3), body='<!-- codex-review-state:v1 {not json} -->')):
            with self.subTest(body=summary['body'][:120]):
                self.assertEqual('pending', evaluate(pull(), [summary, approval(2, 2)], [])['state'])

    def test_bot_verdicts_are_read_in_time_order(self):
        findings = [bot_review(3, HEAD, 3)]
        older_clean = [bot_summary(1, HEAD, 1, 2), approval(2, 2)]
        status = evaluate(pull(), older_clean, findings)
        self.assertEqual('failure', status['state'])
        self.assertEqual('https://example.invalid/review/3', status['target'])
        # A clean summary record dates from the summary's creation, not from its last edit.
        self.assertEqual('failure', evaluate(pull(), [bot_summary(1, HEAD, 1, 9), approval(2, 2)], findings)['state'])
        later_receipt = [bot_comment(4, HEAD, 9), bot_summary(1, HEAD, 1, 2, findings=True), approval(2, 2)]
        self.assertEqual('success', evaluate(pull(), later_receipt, [])['state'])
        self.assertEqual('success', evaluate(pull(), later_receipt, findings)['state'])
        tied = [bot_comment(5, HEAD, 3), approval(2, 2)]
        self.assertEqual('failure', evaluate(pull(), tied, findings)['state'])

    def test_security_edits_to_the_summary_do_not_refresh_its_code_record(self):
        findings = [bot_review(3, HEAD, 3)]
        before = [bot_comment(4, HEAD, 2, digits=10), approval(2, 2)]
        # With no findings, the clean summary counts on its own.
        self.assertEqual('success', evaluate(pull(), [bot_summary(1, HEAD, 1, 2)] + before, [])['state'])
        self.assertEqual('failure', evaluate(pull(), [bot_summary(1, HEAD, 1, 2)] + before, findings)['state'])
        # The bot edits only the security record at 20:04; the clean code record is still the old one.
        self.assertEqual('failure', evaluate(pull(), [bot_summary(1, HEAD, 1, 4)] + before, findings)['state'])
        # A later receipt names only a prefix, which TWIN shares, so it can't clear the findings either.
        twin = [bot_summary(1, HEAD, 1, 6), bot_comment(5, TWIN, 5, digits=10)] + before
        self.assertEqual('failure', evaluate(pull(), twin, findings)['state'])
        # A summary first written after the findings dates from then.
        self.assertEqual('success', evaluate(pull(), [bot_summary(1, HEAD, 4, 6), approval(2, 2)], findings)['state'])
        # A clean verdict naming the full head commit does.
        full = [bot_summary(1, HEAD, 1, 6), bot_comment(5, HEAD, 5)] + before
        self.assertEqual('success', evaluate(pull(), full, findings)['state'])
        clean_review = [bot_review(5, HEAD, 5, body=BOT_CLEAN)]
        self.assertEqual('success', evaluate(pull(), [bot_summary(1, HEAD, 1, 6)] + before, findings + clean_review)['state'])

    def test_unresolved_findings_block_a_summary(self):
        summary = bot_summary(1, HEAD, 1, 3)
        summary['body'] = summary['body'].replace('"has_unresolved_findings": false', '"has_unresolved_findings": true')
        self.assertIn('"has_unresolved_findings": true', summary['body'])
        self.assertEqual('failure', evaluate(pull(), [summary, approval(2, 2)], [])['state'])

    def test_clean_receipt_tied_with_findings_fails_closed(self):
        comments = [bot_comment(1, HEAD, 3), approval(2, 2)]
        status = evaluate(pull(), comments, [bot_review(3, HEAD, 3)])
        self.assertEqual('failure', status['state'])
        self.assertEqual('https://example.invalid/review/3', status['target'])
        comments.append(bot_comment(4, HEAD, 4))
        self.assertEqual('success', evaluate(pull(), comments, [bot_review(3, HEAD, 3)])['state'])

    def test_receipts_count_only_with_the_full_head_commit(self):
        for receipt in (bot_comment(1, HEAD, 1, digits=10), bot_comment(1, TWIN, 1), bot_comment(1, TWIN, 1, digits=10)):
            with self.subTest(receipt=receipt['body'][60:120]):
                self.assertEqual('pending', evaluate(pull(), [receipt, approval(2, 2)], [])['state'])
        self.assertEqual('success', evaluate(pull(), [bot_comment(1, HEAD, 1), approval(2, 2)], [])['state'])

    def test_review_of_a_commit_sharing_the_heads_prefix_does_not_count(self):
        comments = [bot_summary(1, TWIN, 1, 3), bot_comment(4, TWIN, 4, digits=10), approval(2, 2)]
        self.assertEqual('pending', evaluate(pull(), comments, [bot_review(3, TWIN, 3, body=BOT_CLEAN)])['state'])

    def test_security_findings_on_the_head_fail(self):
        status = evaluate(pull(), [bot_summary(1, HEAD, 1, 3, security='findings'), approval(2, 2)], [])
        self.assertEqual('failure', status['state'])
        self.assertEqual('https://example.invalid/comment/1', status['target'])

    def test_running_security_review_of_the_head_waits(self):
        status = evaluate(pull(), [bot_summary(1, HEAD, 1, 3, security='running'), approval(2, 2)], [])
        self.assertEqual('pending', status['state'])

    def test_clean_code_reviews_do_not_override_the_security_review(self):
        clean_review = [bot_review(5, HEAD, 5, body=BOT_CLEAN)]
        running = [bot_summary(1, HEAD, 1, 3, security='running'), approval(2, 2)]
        self.assertEqual('pending', evaluate(pull(), running, clean_review)['state'])
        self.assertEqual('pending', evaluate(pull(), running + [bot_comment(6, HEAD, 6)], [])['state'])
        found = [bot_summary(1, HEAD, 1, 3, security='findings'), approval(2, 2)]
        status = evaluate(pull(), found, clean_review)
        self.assertEqual('failure', status['state'])
        self.assertEqual('https://example.invalid/comment/1', status['target'])

    def test_formal_security_findings_fail_after_a_clean_summary(self):
        status = evaluate(pull(), [bot_summary(1, HEAD, 1, 9), approval(2, 2)],
            [bot_review(3, HEAD, 3, body=BOT_SECURITY)])
        self.assertEqual('failure', status['state'])
        self.assertEqual('https://example.invalid/review/3', status['target'])
        self.assertEqual('success', evaluate(pull(), [bot_summary(1, HEAD, 1, 9), approval(2, 2)],
            [bot_review(3, OLD, 3, body=BOT_SECURITY)])['state'])

    def test_security_review_of_another_commit_decides_nothing(self):
        for security in ('findings', 'running'):
            with self.subTest(security=security):
                summary = bot_summary(1, HEAD, 1, 3, security=security, security_commit=OLD)
                self.assertEqual('success', evaluate(pull(), [summary, approval(2, 2)], [])['state'])

    def test_tied_summaries_with_different_verdicts_fail_closed(self):
        comments = [bot_summary(1, HEAD, 1, 5), bot_summary(2, HEAD, 1, 5, findings=True), approval(3, 3)]
        self.assertEqual('failure', evaluate(pull(), comments, [])['state'])

    def test_open_pull_requests_are_grouped_by_head(self):
        pulls = [{'number': 9, 'state': 'open', 'head': {'sha': HEAD}}, {'number': 4, 'state': 'closed',
            'head': {'sha': HEAD}}, {'number': 2, 'state': 'open', 'head': {'sha': HEAD}},
            {'number': 5, 'state': 'open', 'head': {'sha': OLD}}]
        self.assertEqual({HEAD: [2, 9], OLD: [5]}, gate.heads(pulls))
        self.assertEqual({}, gate.heads([]))

    def test_pull_requests_sharing_a_head_must_all_pass(self):
        passing = evaluate(pull(), [bot_summary(1, HEAD, 1, 3), approval(2, 2)], [])
        waiting = evaluate(pull(), [bot_summary(1, HEAD, 1, 3)], [])
        failing = evaluate(pull('no track'), [], [])
        self.assertEqual((7, passing), gate.combine([(7, passing)]))
        number, status = gate.combine([(3, passing), (8, waiting)])
        self.assertEqual((8, 'pending'), (number, status['state']))
        self.assertTrue(status['description'].startswith('#8: Waiting for'))
        number, status = gate.combine([(3, passing), (8, waiting), (9, failing)])
        self.assertEqual((9, 'failure'), (number, status['state']))
        self.assertLessEqual(len(status['description']), 140)
        self.assertEqual(4, gate.combine([(6, waiting), (4, waiting)])[0])
        number, status = gate.combine([(3, passing), (5, passing)])
        self.assertEqual((3, 'success'), (number, status['state']))

    def test_base_change_is_the_latest_base_event(self):
        events = [{'event': 'base_ref_changed', 'created_at': '2026-12-06T20:03:00Z'},
            {'event': 'labeled', 'created_at': '2026-12-06T20:09:00Z'},
            {'event': 'base_ref_force_pushed', 'created_at': '2026-12-06T20:05:00Z'},
            {'event': 'automatic_base_change_failed', 'created_at': '2026-12-06T20:08:00Z'}]
        self.assertEqual('2026-12-06T20:05:00Z', gate.base_changed(events))
        # GitHub retargets a pull request itself when its base branch merges and is deleted.
        events.append({'event': 'automatic_base_change_succeeded', 'created_at': '2026-12-06T20:07:00Z'})
        self.assertEqual('2026-12-06T20:07:00Z', gate.base_changed(events))
        self.assertIsNone(gate.base_changed([{'event': 'labeled', 'created_at': '2026-12-06T20:09:00Z'}]))

    def test_approvals_from_before_a_base_change_do_not_count(self):
        since = '2026-12-06T20:05:00Z'
        reviewed = [bot_summary(1, HEAD, 1, 3), approval(2, 4)]
        self.assertEqual('success', evaluate(pull(), reviewed, [])['state'])
        status = gate.evaluate(pull(), reviewed, [], 'zwilcox', since)
        self.assertEqual('pending', status['state'])
        self.assertIn('Track B (Codex) approval and a clean Codex bot review', status['description'])
        self.assertIn('since its base changed', status['description'])
        # An approval made at the moment of the change is not newer than it.
        self.assertEqual('pending', gate.evaluate(pull(), [bot_comment(1, HEAD, 6), approval(2, 5)], [], 'zwilcox',
            since)['state'])
        self.assertEqual('success', gate.evaluate(pull(), reviewed + [bot_comment(3, HEAD, 6), approval(4, 7)], [],
            'zwilcox', since)['state'])

    def test_a_base_change_does_not_clear_change_requests_or_findings(self):
        since = '2026-12-06T20:05:00Z'
        refused = [bot_comment(1, HEAD, 1), approval(2, 2, verdict='requests changes on')]
        self.assertEqual('failure', gate.evaluate(pull(), refused, [], 'zwilcox', since)['state'])
        flagged = [approval(1, 6)]
        self.assertEqual('failure', gate.evaluate(pull(), flagged, [bot_review(2, HEAD, 2)], 'zwilcox',
            since)['state'])
        self.assertEqual('failure', gate.evaluate(pull(), flagged + [bot_summary(3, HEAD, 1, 2, findings=True)], [],
            'zwilcox', since)['state'])

    def test_a_summary_edited_after_a_base_change_needs_a_new_bot_review(self):
        since = '2026-12-06T20:05:00Z'
        # The edit at minute 7 carries over the clean code review made before the change.
        carried = [bot_summary(1, HEAD, 1, 7), approval(2, 8)]
        self.assertEqual('pending', gate.evaluate(pull(), carried, [], 'zwilcox', since)['state'])
        # A receipt from before the change does not make it fresh.
        self.assertEqual('pending', gate.evaluate(pull(), carried + [bot_comment(3, HEAD, 4, digits=10)], [],
            'zwilcox', since)['state'])
        # A receipt of another commit does not either.
        self.assertEqual('pending', gate.evaluate(pull(), carried + [bot_comment(3, OLD, 6, digits=10)], [],
            'zwilcox', since)['state'])
        # Nor does a new receipt that shows only a prefix, which a different commit can share.
        for commit in (HEAD, TWIN):
            with self.subTest(commit=commit):
                self.assertEqual('pending', gate.evaluate(pull(), carried + [bot_comment(3, commit, 6, digits=10)], [],
                    'zwilcox', since)['state'])
        self.assertEqual('pending', gate.evaluate(pull(), carried + [bot_comment(3, TWIN, 6)], [], 'zwilcox',
            since)['state'])
        reviewed = gate.evaluate(pull(), carried + [bot_comment(3, HEAD, 6)], [], 'zwilcox', since)
        self.assertEqual('success', reviewed['state'])
        clean = BOT_CLEAN.replace('<!-- codex-review-receipt:v1 -->\n\n', '')
        formal = gate.evaluate(pull(), carried, [bot_review(3, HEAD, 6, body=clean)], 'zwilcox', since)
        self.assertEqual('success', formal['state'])
        stale = gate.evaluate(pull(), [approval(2, 8)], [bot_review(3, HEAD, 4, body=clean)], 'zwilcox', since)
        self.assertEqual('pending', stale['state'])

    def test_only_a_new_clean_code_review_freshens_a_summary_after_a_base_change(self):
        since = '2026-12-06T20:05:00Z'
        carried = [bot_summary(1, HEAD, 1, 8), approval(2, 9)]
        clean = BOT_CLEAN.replace('<!-- codex-review-receipt:v1 -->\n\n', '')
        # A dismissed review, even a clean one, leaves the gate waiting.
        for body in (clean, BOT_SUGGESTIONS):
            with self.subTest(body=body[:30]):
                dismissed = gate.evaluate(pull(), carried, [bot_review(3, HEAD, 6, body=body, state='DISMISSED')],
                    'zwilcox', since)
                self.assertEqual('pending', dismissed['state'])
        # A review with findings, then the summary edit carrying the old clean record: the findings still block.
        flagged = gate.evaluate(pull(), carried, [bot_review(3, HEAD, 6)], 'zwilcox', since)
        self.assertEqual('failure', flagged['state'])
        self.assertEqual('https://example.invalid/review/3', flagged['target'])
        # A security review of the head is not a code review.
        secured = gate.evaluate(pull(), [bot_summary(1, HEAD, 1, 8, security=None), approval(2, 9)],
            [bot_review(3, HEAD, 6, body=BOT_SECURITY.replace('Here are some automated security review suggestions'
                ' for this pull request.', clean.split('\n')[0]), state='DISMISSED')], 'zwilcox', since)
        self.assertEqual('pending', secured['state'])
        # A clean receipt is fresh only if it names the full head commit ID.
        self.assertEqual('pending', gate.evaluate(pull(), carried + [bot_comment(3, HEAD, 6, digits=10)], [],
            'zwilcox', since)['state'])
        self.assertEqual('success', gate.evaluate(pull(), carried + [bot_comment(3, HEAD, 6)], [],
            'zwilcox', since)['state'])

    def test_an_unchanged_verdict_writes_no_new_status(self):
        status = evaluate(pull(), [bot_summary(1, HEAD, 1, 3), approval(2, 2)], [])
        target = status['target']

        def written(state, description, url, login=gate.WRITER, context=gate.CONTEXT):
            return {'context': context, 'state': state, 'description': description, 'target_url': url,
                'creator': {'login': login}}

        same = written(status['state'], status['description'], target)
        self.assertTrue(gate.unchanged([same], status, target))
        self.assertTrue(gate.unchanged([written('failure', 'x', 'y', context='other'), same], status, target))
        self.assertFalse(gate.unchanged([], status, target))
        # Only the newest status for the context counts; a matching older one does not.
        withdrawn = evaluate(pull(), [bot_summary(1, HEAD, 1, 3), approval(2, 2), approval(3, 4,
            verdict='requests changes on')], [])
        self.assertEqual('failure', withdrawn['state'])
        self.assertFalse(gate.unchanged([same], withdrawn, withdrawn['target']))
        self.assertFalse(gate.unchanged([written('failure', withdrawn['description'], withdrawn['target']), same],
            status, target))
        # A matching status someone else wrote is written again under the workflow's name.
        self.assertFalse(gate.unchanged([written(status['state'], status['description'], target, login='zwilcox')],
            status, target))
        self.assertFalse(gate.unchanged([written(status['state'], status['description'], 'elsewhere')], status, target))
        # With the gate's app writing, only the app's own statuses count as already written.
        by_app = written(status['state'], status['description'], target, login='cross-track-review[bot]')
        self.assertTrue(gate.unchanged([by_app], status, target, 'cross-track-review[bot]'))
        self.assertFalse(gate.unchanged([same], status, target, 'cross-track-review[bot]'))

    def test_changing_the_review_handoff_fails_whatever_the_reviews_say(self):
        approved = [bot_comment(1, HEAD, 1), approval(2, 2)]
        other = {'filename': '.github/workflows/ci.yml', 'status': 'modified'}
        self.assertEqual('success', evaluate(pull(), approved, [], [other])['state'])
        for change in ({'filename': gate.HANDOFF, 'status': 'added'}, {'filename': gate.HANDOFF, 'status': 'modified'},
                {'filename': gate.HANDOFF, 'status': 'removed'},
                {'filename': '.github/workflows/event.yml', 'previous_filename': gate.HANDOFF, 'status': 'renamed'}):
            status = evaluate(pull(), approved, [], [other, change])
            self.assertEqual('failure', status['state'], change)
            self.assertIn(gate.HANDOFF, status['description'])
            self.assertLessEqual(len(status['description']), 140)

    def test_more_files_than_github_lists_fail(self):
        approved = [bot_comment(1, HEAD, 1), approval(2, 2)]
        listed = [{'filename': f'src/{index}.c', 'status': 'modified'} for index in range(3)]
        self.assertEqual('success', evaluate(dict(pull(), changed_files=3), approved, [], listed)['state'])
        self.assertEqual('failure', evaluate(dict(pull(), changed_files=4), approved, [], listed)['state'])

    def test_record_reads_the_pull_requests_files(self):
        listings = {'issues/7/comments': [bot_comment(1, HEAD, 1), approval(2, 2)], 'pulls/7/reviews': [],
            'issues/7/events?per_page=100': [], f'commits/{HEAD}/statuses?per_page=100': [],
            'pulls/7/files?per_page=100': [{'filename': gate.HANDOFF, 'status': 'modified'}]}
        options = mock.Mock(agent_login='zwilcox', repo='o/r', writer=gate.WRITER, dry_run=True, branch='main')
        output = io.StringIO()
        with mock.patch.object(gate, 'api', return_value=gate.json.dumps(dict(pull(), number=7, state='open'))), \
                mock.patch.object(gate, 'listing', side_effect=lambda path: listings[path.split('repos/o/r/', 1)[1]]), \
                contextlib.redirect_stdout(output):
            gate.record(options, 'repos/o/r', HEAD, [7])
        self.assertEqual('failure', gate.json.loads(output.getvalue())['state'])

    def test_a_green_head_loses_its_status_when_its_base_or_track_changes(self):
        approved = [bot_comment(1, HEAD, 1), approval(2, 2)]
        self.assertEqual('success', evaluate(pull(), approved, [])['state'])
        # The author's track becomes the approving track's, so that approval no longer counts.
        self.assertEqual('pending', evaluate(pull(body='Fixes #262.\n\nTrack: B\n'), approved, [])['state'])
        self.assertEqual('failure', evaluate(pull(body='Fixes #262.\n'), approved, [])['state'])
        self.assertEqual('pending', evaluate(pull(base='feature'), approved, [])['state'])
        self.assertEqual('pending', gate.evaluate(pull(), approved, [], 'zwilcox', '2026-12-06T20:05:00Z')['state'])

    def test_only_pull_requests_into_main_pass(self):
        approved = [bot_comment(1, HEAD, 1), approval(2, 2)]
        self.assertEqual('success', evaluate(pull(), approved, [])['state'])
        status = evaluate(pull(base='feature'), approved, [])
        self.assertEqual('pending', status['state'])
        self.assertIn('feature', status['description'])
        self.assertEqual('success', gate.evaluate(pull(base='feature'), approved, [], 'zwilcox', branch='feature')['state'])

    def test_pull_requests_into_main_decide_a_shared_head(self):
        def run(pulls):
            listings = {f'commits/{HEAD}/statuses?per_page=100': []}
            for number, base, comments in pulls:
                listings.update({f'issues/{number}/comments': comments, f'pulls/{number}/reviews': [],
                    f'issues/{number}/events?per_page=100': [], f'pulls/{number}/files?per_page=100': []})
            bases = {number: base for number, base, _ in pulls}
            options = mock.Mock(agent_login='zwilcox', repo='o/r', writer=gate.WRITER, dry_run=True, branch='main')
            output = io.StringIO()
            fetch = lambda path: gate.json.dumps(dict(pull(base=bases[int(path.rsplit('/', 1)[1])]),
                number=int(path.rsplit('/', 1)[1]), state='open'))
            with mock.patch.object(gate, 'api', side_effect=fetch), \
                    mock.patch.object(gate, 'listing', side_effect=lambda path: listings[path.split('repos/o/r/', 1)[1]]), \
                    contextlib.redirect_stdout(output):
                gate.record(options, 'repos/o/r', HEAD, sorted(bases))
            return gate.json.loads(output.getvalue())
        approved = [bot_comment(1, HEAD, 1), approval(2, 2)]
        self.assertEqual('success', run([(3, 'main', approved), (4, 'feature', [])])['state'])
        self.assertEqual('pending', run([(3, 'main', []), (4, 'feature', approved)])['state'])
        # Another pull request into main with the same head needs its own approvals.
        self.assertEqual('success', run([(3, 'main', approved)])['state'])
        self.assertEqual('pending', run([(3, 'main', approved), (4, 'main', [])])['state'])
        self.assertEqual('success', run([(3, 'main', approved), (4, 'main', approved)])['state'])
        alone = run([(4, 'feature', approved)])
        self.assertEqual('pending', alone['state'])
        self.assertIn('feature', alone['description'])

    def test_description_fits_the_status_limit(self):
        status = evaluate(pull(), [approval(1, 1, verdict='requests changes on')], [bot_review(2, HEAD, 2)])
        self.assertEqual('failure', status['state'])
        self.assertLessEqual(len(status['description']), 140)


if __name__ == '__main__':
    unittest.main()
