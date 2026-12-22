from types import SimpleNamespace

import pytest

from tracker.providers import pypi


@pytest.mark.parametrize('attributes, expected, reason', [
    ({}, False, None),
    ({'yanked': False}, False, None),
    ({'yanked': ''}, False, ''),
    ({'yanked': True}, True, None),
    ({'yanked': 'Broken source archive'}, True, 'Broken source archive'),
    ({'yanked': None}, None, None),
])
def test_exact_file_withdrawal_uses_simple_api_yanked_semantics(attributes, expected, reason):
    url = 'https://files.pythonhosted.org/packages/aa/widget-1.0.tar.gz'
    settings = {'pypi': {'name': 'widget', 'version': '1.0', 'url': url}}
    row = {'filename': 'widget-1.0.tar.gz', 'url': url, **attributes}
    calls = []

    def json(method, requested_url, **kwargs):
        calls.append((method, requested_url, kwargs))
        return {'files': [row]}

    result = pypi.withdrawal(settings, '1.0', SimpleNamespace(json=json))

    assert result.yanked is expected
    assert result.yanked_reason == reason
    assert result.withdrawal_field == 'file yanked'
    assert result.url == url
    assert calls == [('GET', 'https://pypi.org/simple/widget/',
                      {'accept': 'application/vnd.pypi.simple.v1+json'})]
