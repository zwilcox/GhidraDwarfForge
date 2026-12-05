"""Compare analyzeHeadless stderr with the same JDK's version probe."""
import os


def matches_java_version(stderr, version_stderr):
    if not version_stderr or not stderr.endswith(version_stderr):
        return False
    extra = stderr[:-len(version_stderr)]
    if not extra:
        return True

    # LaunchSupport and the analyzer each start a JVM with the inherited options.
    notices = (('JDK_JAVA_OPTIONS', 'NOTE: Picked up '), ('JAVA_TOOL_OPTIONS', 'Picked up '),
               ('_JAVA_OPTIONS', 'Picked up '))
    banners = b''.join(os.fsencode(f'{prefix}{name}: {os.environ[name]}{os.linesep}')
                       for name, prefix in notices if name in os.environ)
    if not banners or not version_stderr.startswith(banners):
        return False
    repeats, remainder = divmod(len(extra), len(banners))
    return remainder == 0 and extra == banners * repeats
