# -*- coding: utf-8 -*-
# POC: 3G Wireless Gateway Detection  [severity: info]
# 源文件: 3g-wireless-gateway.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': '3g-wireless-gateway',
 'info': {'name': '3G Wireless Gateway Detection',
          'author': 'pussycat0x',
          'severity': 'info',
          'description': 'A 3G wireless gateway was detected.',
          'reference': ['https://www.exploit-db.com/ghdb/7050'],
          'classification': {'cwe-id': 'CWE-200'},
          'metadata': {'max-request': 1},
          'tags': 'panel,router,edb'},
 'http': [{'method': 'GET',
           'path': ['{{BaseURL}}/htmlcode/html/indexdefault.asp'],
           'matchers-condition': 'and',
           'matchers': [{'type': 'word',
                         'words': ['g_i3gState', 'g_sysinfo_sim_state', 'g_iUID'],
                         'condition': 'and'},
                        {'type': 'status', 'status': [200]}]}]}
