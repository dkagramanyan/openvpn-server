#!/usr/bin/env python3
"""Browser regressions with synthetic API responses; no production/network probes.

Run with Playwright installed: python tests/browser-settings.py
Uses system Chrome by default. Set CHROME_BIN to another Chromium binary.
"""
import copy
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

STATIC = Path(__file__).resolve().parents[1] / 'services/web/app/static'
SHOTS = os.environ.get('SCREENSHOT_DIR', '/tmp')
BASE_NETWORK = dict(vpn_subnet='10.8.0.0/24', pool_first='10.8.0.2', pool_last='10.8.0.99', guest_subnet='10.8.0.128/25',
    dns_servers=['1.1.1.1'], routes=[], proxy_cidrs=['127.0.0.1/32'],
    gateway=dict(domain='example.test', openvpn_host='openvpn.example.test', trusted_cidrs=['192.0.2.0/24']))


def scenario(browser):
    context = browser.new_context(viewport={'width': 1440, 'height': 1000},
        user_agent='Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1')
    page = context.new_page()
    errors, saved, calls, log_queries = [], [], [], []
    page.on('pageerror', lambda error: errors.append(str(error)))
    network = copy.deepcopy(BASE_NETWORK)
    relay = dict(enabled=True, url='https://example.test:9444', transport='http2')
    block_save = [False]
    xray = dict(enabled=True, inbound_ids=[2], error=None, inbounds=[
        dict(id=1, title='VLESS REALITY', port=8445, protocol='vless', remark='REALITY', enable=True),
        dict(id=2, title='VLESS REALITY XHTTP', port=8447, protocol='vless', remark='XHTTP', enable=True)])
    xray_sent = []
    debug_puts = []
    def handle(route):
        path = urlsplit(route.request.url).path
        method = route.request.method
        if path.startswith('/api/'):
            calls.append((method, path))
            if path == '/api/clients/alice/relay-download':
                route.fulfill(status=403, content_type='text/plain', body='Forbidden')
                return
            if path == '/api/logs':
                log_queries.append(urlsplit(route.request.url).query)
                route.fulfill(content_type='application/json', body=json.dumps([dict(source='relay', ts=1765800000, line='relay line')]))
                return
            if path in ('/api/xray/settings', '/api/xray/protocols') and method != 'GET':
                xray_sent.append(route.request.post_data_json)
                if path.endswith('protocols'):
                    xray['inbounds'].append(dict(id=3, title='Hysteria2', port=8446, protocol='hysteria', remark='Hysteria2', enable=True))
                    xray['inbound_ids'].append(3)
                else:
                    xray.update(xray_sent[-1])
                route.fulfill(content_type='application/json', body='{}')
                return
            if path == '/api/relay/debug' and method == 'PUT':
                debug_puts.append(route.request.post_data_json)
                route.fulfill(content_type='application/json', body=json.dumps({**debug_puts[-1], 'applied': True}))
                return
            if path == '/api/network/discovery':
                result = dict(server_ipv4='192.0.2.20', gateway_ipv4='192.0.2.10', website_ipv4s=['192.0.2.10'],
                    interfaces=[dict(name='eth0', address='192.0.2.20', network='192.0.2.0/24')], suggestions={
                        'proxy_cidrs':dict(value=['192.0.2.10/32'], source='actual proxy'),
                    })
            elif path == '/api/network/settings' and method == 'PUT':
                if block_save[0]:
                    route.fulfill(status=403, content_type='text/plain', body='Forbidden'); return
                body = route.request.post_data_json
                if (body.get('relay') or {}).get('dns_servers')==['192.0.2.66']:
                    route.fulfill(status=400, content_type='application/json', body=json.dumps({'detail':'No DNS server answers: 192.0.2.66. The relay could not look up any name.'})); return
                saved.append(body)
                network.update({key:value for key,value in body.items() if key not in ('relay','remote')})
                relay.update(body['relay'])
                result = {'settings':network, 'relay':relay, 'restart_required':True}
            else:
                data = {
                    '/api/me':dict(username='admin', guest_sub='10.8.0.128/25'),
                    '/api/settings':dict(remote=dict(host='example.test',remotes=[dict(proto='udp',port=21197),dict(proto='tcp',port=21196)]),listen=[dict(proto='udp',port=1197),dict(proto='tcp',port=1196)],tfa_issuer='OpenVPN',poll_interval=5,version='test'),
                    '/api/relay/settings':relay, '/api/network/settings':network,
                    '/api/xray/settings':xray, '/api/telegram/admins':dict(admins=[]),
                    '/api/relay/status':dict(ready=True, policy_ready=True, events=[], active=[], clients=[], debug=False, metrics={}),
                }
                result = data.get(path,{})
            route.fulfill(content_type='application/json',body=json.dumps(result))
        else:
            file = STATIC / (path.rsplit('/',1)[-1] if path.startswith('/static/') else 'index.html')
            route.fulfill(content_type='text/javascript' if file.suffix=='.js' else 'text/css' if file.suffix=='.css' else 'text/html',body=file.read_text())
    page.route('http://example.test/**',handle)
    page.goto('http://example.test/#/settings/gateway')
    page.get_by_role('heading',name='Reverse proxy',exact=True).wait_for()
    page.get_by_text('Reverse proxy: 192.0.2.10',exact=False).wait_for()
    proxies = page.get_by_label('Proxy addresses',exact=True)
    assert proxies.input_value()=='192.0.2.10/32'          # loopback only: detection fills it in
    assert page.get_by_role('button',name='Save and download gateway file').count()==0
    # Detection never overwrites a value that is already there.
    proxies.fill('192.0.2.99/32')
    page.get_by_role('button',name='Detect addresses',exact=True).click()
    page.get_by_text('Nothing changed',exact=False).wait_for()
    assert proxies.input_value()=='192.0.2.99/32'
    page.get_by_label('Trusted networks',exact=True).fill('')
    page.get_by_role('button',name='Save',exact=True).click()
    page.get_by_text('All changes saved',exact=False).wait_for()
    body=saved[-1]
    assert body['remote']=={'host':'example.test','ports':{'udp':21197,'tcp':21196}}
    assert body['relay']['url']=='https://example.test:9444'
    assert body['proxy_cidrs']==['192.0.2.99/32']
    assert body['gateway']=={'domain':'example.test','openvpn_host':'openvpn.example.test','trusted_cidrs':[]}
    page.screenshot(path=os.path.join(SHOTS,'settings-desktop.png'),full_page=True)
    page.set_viewport_size({'width':390,'height':844})
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    page.screenshot(path=os.path.join(SHOTS,'settings-mobile.png'),full_page=True)
    # A refused save shows a readable message.
    block_save[0]=True
    proxies.fill('192.0.2.98/32')
    page.get_by_role('button',name='Save',exact=True).click()
    page.get_by_text('Blocked.',exact=False).first.wait_for()
    # The relay settings are on the Relay page (old bookmark #/settings/relay). Saving them sends the
    # other panes as saved, and address detection does not run there: nothing hidden turns unsaved.
    block_save[0]=False
    detections = calls.count(('POST','/api/network/discovery'))
    page.set_viewport_size({'width':1440,'height':1000})
    page.goto('http://example.test/#/settings/relay')
    page.reload()
    relay_host = page.get_by_label('Relay address in profiles',exact=True)
    relay_host.wait_for()
    page.get_by_text('All changes saved',exact=False).wait_for()
    assert page.get_by_role('button',name='Save and restart VPN').count()==0
    assert relay_host.input_value()=='example.test' and page.get_by_label('Public port (UDP and TCP)').input_value()=='9444'
    dns = page.get_by_label('DNS servers',exact=True)
    assert dns.input_value()=='1.1.1.1'                  # OpenVPN's until changed here
    relay_host.fill('relay.example.test')
    page.get_by_label('Public port (UDP and TCP)').fill('9443')
    page.get_by_text('Unsaved: Profile address',exact=False).wait_for()
    page.get_by_role('button',name='Save',exact=True).click()
    page.get_by_text('All changes saved',exact=False).wait_for()
    body=saved[-1]
    assert body['relay']['url']=='https://relay.example.test:9443'
    assert body['relay']['dns_servers'] is None and body['relay']['guest_blocked'] is None   # still OpenVPN's
    assert body['proxy_cidrs']==['192.0.2.99/32'] and body['gateway']['trusted_cidrs']==[]
    dns.fill('192.0.2.53')
    page.get_by_text('Unsaved: Relay network',exact=False).wait_for()
    page.get_by_role('button',name='Save',exact=True).click()
    page.get_by_text('All changes saved',exact=False).wait_for()
    assert saved[-1]['relay']['dns_servers']==['192.0.2.53'] and saved[-1]['relay']['guest_blocked'] is None
    # A refused value: the reason is shown and nothing is saved.
    dns.fill('192.0.2.66')
    page.get_by_role('button',name='Save',exact=True).click()
    page.get_by_text('No DNS server answers',exact=False).first.wait_for()
    assert saved[-1]['relay']['dns_servers']==['192.0.2.53']
    dns.fill('192.0.2.53')
    # The log: stored lines, then a time range.
    page.get_by_text('relay line',exact=False).wait_for()
    page.get_by_label('From',exact=True).fill('2026-12-15T10:00')
    page.get_by_role('button',name='Newest',exact=True).wait_for()
    assert any('since=' in q and 'source=relay' in q for q in log_queries), log_queries
    # The complete log: one click, one PUT, no restart.
    complete = page.get_by_label('complete log',exact=True)
    assert not complete.is_checked()
    complete.check()
    page.get_by_text('Complete log on',exact=True).wait_for()
    assert debug_puts==[{'debug':True}] and complete.is_checked()
    assert calls.count(('POST','/api/network/discovery'))==detections   # none on this page
    assert page.locator('.nav a.active').inner_text().strip()=='Relay'
    page.screenshot(path=os.path.join(SHOTS,'relay-desktop.png'),full_page=True)
    # The 3x-ui page: protocols with a toggle each; one that is added is on at once.
    page.set_viewport_size({'width':390,'height':844})
    page.goto('http://example.test/#/xui')
    page.reload()
    page.get_by_label('Type',exact=True).select_option('hysteria2')
    assert page.get_by_label('Port',exact=True).input_value()=='8446'
    page.locator('.check-card',has_text='TCP port 8445').click()            # not saved yet: stays through Add
    page.get_by_role('button',name='Add',exact=True).click()
    page.get_by_text('UDP port 8446',exact=False).wait_for()
    assert xray_sent==[{'kind':'hysteria2','port':8446}]
    page.get_by_role('button',name='Save',exact=True).click()
    page.get_by_text('Xray settings saved',exact=False).wait_for()
    assert xray_sent[-1]=={'enabled':True,'inbound_ids':[2,3,1]}         # the order chosen before stays
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    page.screenshot(path=os.path.join(SHOTS,'xui-mobile.png'),full_page=True)
    assert not errors,errors
    context.close()


with sync_playwright() as playwright:
    browser=playwright.chromium.launch(executable_path=os.environ.get('CHROME_BIN','/usr/bin/google-chrome'),headless=True)
    scenario(browser)
    browser.close()
print('PASS: detected suggestions, kept values, the saved body, readable 403 errors, mobile layouts, the Relay page settings and the Xray protocols')
