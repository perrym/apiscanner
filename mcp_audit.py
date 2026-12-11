"""Bounded MCP Streamable HTTP discovery and explicit tool-call auditing.
Supports the 2025-03-26, 2025-06-18 and 2025-11-25 protocol revisions.
Server metadata is untrusted evidence, never executable scanner instructions.
"""
from __future__ import annotations
import json
import re
import time
from pathlib import Path
from urllib.parse import urlsplit
import requests
from requests.adapters import HTTPAdapter

VERSIONS = ('2025-11-25', '2025-06-18', '2025-03-26')
MAX_BYTES = 1024 * 1024
MAX_ITEMS = 1000

class MCPError(Exception):
    pass

class MCPDenied(MCPError):
    pass

class MCPMethodUnavailable(MCPError):
    pass

class MCPAuditor:
    def __init__(self, session, url, *, timeout=5, version=VERSIONS[0], max_pages=10):
        parsed = urlsplit(url)
        if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password or parsed.fragment or parsed.query:
            raise ValueError('MCP requires a complete HTTP(S) endpoint URL without credentials, query or fragment')
        if version not in VERSIONS or not 0 < timeout <= 600 or not 1 <= max_pages <= 100:
            raise ValueError('Invalid MCP protocol version, timeout or page limit')
        self.session, self.url = session, url
        self.timeout, self.version, self.max_pages = timeout, version, max_pages
        self.session_id = None
        self.next_id = 0
        self.last_response_headers = {}
        self.issues, self.diagnostics = [], []
        self.inventory = dict(transport='streamable-http',tools=[],resources=[],resourceTemplates=[],prompts=[])
        self.coverage = dict(audit='MCP',started=0,completed=0,failed=0,skipped=0,scope_limited=True,
            checks={},tool_calls=0,resource_reads=0,prompt_gets=0,
            unsupported_tests=['stdio','legacy HTTP+SSE','2026 protocol revisions',
                'SSE reconnection','automatic tool fuzzing','cross-user tool authorization','token audience/signature verification','prompt injection with AI client'],
            note='Counts describe HTTP POST requests. Discovery and transport/auth observations; explicit tool calls only. Tool metadata cannot prove implementation safety.')
        for scheme in ('http://','https://'):
            self.session.mount(scheme,HTTPAdapter(max_retries=0))

    def _diagnostic(self, phase, error):
        self.diagnostics.append(dict(audit='MCP',url=self.url,phase=phase,error=str(error),execution_status='failed'))

    def _issue(self, description, severity='Info', **extra):
        # No request credentials or raw tool results are retained in findings.
        self.issues.append(dict(endpoint=self.url,url=self.url,method='POST',description=description,
            severity=severity,status_code=200,confidence='low' if severity=='Info' else 'medium',extra=extra))

    def _headers(self, overrides=None):
        headers = {'Accept':'application/json, text/event-stream','Content-Type':'application/json'}
        if self.session_id:
            headers['Mcp-Session-Id'] = self.session_id
        if self.next_id > 1:
            headers['MCP-Protocol-Version'] = self.version
        headers.update(overrides or {})
        return headers

    @staticmethod
    def _validate_message(message, request_id):
        if not isinstance(message,dict) or message.get('jsonrpc')!='2.0':
            raise MCPError('Invalid JSON-RPC message')
        if 'method' in message:
            # Capabilities advertised by this client are empty. Never execute server requests.
            if 'id' in message:
                raise MCPError('Unsupported server-to-client request')
            return None
        if message.get('id') != request_id or type(message.get('id')) is not type(request_id):
            raise MCPError('JSON-RPC response ID mismatch')
        if ('result' in message) == ('error' in message):
            raise MCPError('Response must contain exactly one result or error')
        if 'error' in message:
            error=message['error']
            if isinstance(error,dict) and error.get('code')==-32601:
                raise MCPMethodUnavailable('JSON-RPC method unavailable')
            raise MCPError('JSON-RPC error code: '+str(error.get('code') if isinstance(error,dict) else 'invalid error'))
        if not isinstance(message['result'],dict):
            raise MCPError('Expected an object result')
        return message['result']

    def _read_result(self, response, request_id):
        ctype=response.headers.get('Content-Type','').split(';',1)[0].strip().lower()
        if ctype not in ('application/json','text/event-stream'):
            raise MCPError('Endpoint did not return MCP JSON or SSE')
        deadline=time.monotonic()+self.timeout
        total=0; buf=bytearray(); data=[]
        for chunk in response.iter_content(chunk_size=1 if ctype=='text/event-stream' else 4096):
            if time.monotonic()>deadline:
                raise MCPError('MCP response exceeded total read deadline')
            total+=len(chunk)
            if total>MAX_BYTES:
                raise MCPError('MCP response exceeds 1 MiB limit')
            buf.extend(chunk)
            if ctype=='text/event-stream' and chunk==b'\n':
                line=bytes(buf).decode('utf-8').rstrip('\r\n');buf.clear()
                if line.startswith('data:'):
                    data.append(line[5:].lstrip(' '))
                elif not line and data:
                    event='\n'.join(data);data=[]
                    if not event.strip():
                        continue
                    result=self._validate_message(json.loads(event),request_id)
                    if result is not None:
                        return result
        if ctype=='application/json':
            return self._validate_message(json.loads(bytes(buf).decode('utf-8')),request_id)
        raise MCPError('SSE ended before the matching JSON-RPC response; resumable streams not supported')

    def rpc(self, method, params=None, *, notification=False, headers=None, allow_denied=False, optional_method=False):
        self.next_id+=1
        payload=dict(jsonrpc='2.0',method=method)
        if not notification:
            payload['id']=self.next_id
        if params is not None:
            payload['params']=params
        self.coverage['started']+=1
        try:
            response=self.session.post(self.url,json=payload,headers=self._headers(headers),
                timeout=self.timeout,allow_redirects=False,stream=True)
            try:
                if allow_denied and response.status_code in (401,403):
                    result={'denied':True,'status':response.status_code}
                elif notification:
                    if response.status_code!=202:
                        raise MCPError('Initialized notification requires HTTP 202; received '+str(response.status_code))
                    result={}
                else:
                    if response.status_code!=200:
                        raise MCPError('MCP request returned HTTP '+str(response.status_code)+'; redirects are not followed')
                    self.last_response_headers={
                        name: response.headers.get(name,'')
                        for name in ('Access-Control-Allow-Origin','Access-Control-Allow-Credentials',
                                     'Access-Control-Allow-Headers','Cache-Control')
                        if response.headers.get(name)
                    }
                    result=self._read_result(response,payload['id'])
                    if method=='initialize':
                        sid=response.headers.get('Mcp-Session-Id')
                        if sid and (len(sid)>1024 or not re.fullmatch(r'[\x21-\x7e]+',sid)):
                            raise MCPError('Invalid MCP session identifier')
                        self.session_id=sid
            finally:
                response.close()
        except Exception as exc:
            if optional_method and isinstance(exc,MCPMethodUnavailable):
                self.coverage['completed']+=1
                return {'unsupported':True}
            self.coverage['failed']+=1
            self._diagnostic(method,type(exc).__name__+': '+str(exc) if isinstance(exc,MCPError) else type(exc).__name__)
            raise MCPError('MCP '+method+' failed') from exc
        self.coverage['completed']+=1
        return result

    def initialize(self, *, allow_denied=False):
        result=self.rpc('initialize',dict(protocolVersion=self.version,capabilities={},
            clientInfo={'name':'APIScan','version':'5.5.0'}),allow_denied=allow_denied)
        if result.get('denied'):
            return result
        if result.get('protocolVersion') not in VERSIONS:
            raise MCPError('Server negotiated an unsupported protocol version')
        self.version=result['protocolVersion']
        if not isinstance(result.get('capabilities'),dict) or not isinstance(result.get('serverInfo'),dict):
            raise MCPError('Missing initialization capabilities or serverInfo')
        for capability in ('tools','resources','prompts'):
            if capability in result['capabilities'] and not isinstance(result['capabilities'][capability],dict):
                raise MCPError('Invalid advertised capability')
        self.inventory['protocolVersion']=self.version
        self.inventory['serverInfo']=result['serverInfo']
        self.inventory['capabilities']=result['capabilities']
        self.rpc('notifications/initialized',notification=True)
        return result

    def _list(self, method, key, allow_denied=False):
        cursor=None;seen=set();items=[]
        for page in range(self.max_pages):
            result=self.rpc(method,{'cursor':cursor} if cursor else {},allow_denied=allow_denied,optional_method=method=='resources/templates/list')
            if result.get('denied'):
                raise MCPDenied('Discovery requires authentication')
            if result.get('unsupported'):
                self.coverage['checks'][method]='not_applicable'
                return []
            batch=result.get(key)
            if not isinstance(batch,list) or any(not isinstance(item,dict) for item in batch):
                raise MCPError('Invalid '+key+' list')
            items.extend(batch)
            if len(items)>MAX_ITEMS:
                raise MCPError('Discovery exceeds 1000 item limit')
            self.inventory[key]=items
            cursor=result.get('nextCursor')
            if not cursor:
                return items
            if not isinstance(cursor,str) or cursor in seen:
                raise MCPError('Repeated or invalid pagination cursor')
            seen.add(cursor)
        raise MCPError('Discovery page limit reached; inventory is incomplete')

    def discover(self,allow_denied=False):
        caps=self.inventory['capabilities']
        for capability,method,key in [('tools','tools/list','tools'),('resources','resources/list','resources'),
                ('resources','resources/templates/list','resourceTemplates'),('prompts','prompts/list','prompts')]:
            if capability in caps:
                self._list(method,key,allow_denied)
        from jsonschema import Draft202012Validator
        from jsonschema.exceptions import SchemaError
        names=set()
        for tool in self.inventory['tools']:
            name=tool.get('name')
            if not isinstance(name,str) or not name or name in names or not isinstance(tool.get('inputSchema'),dict):
                raise MCPError('Invalid or duplicate tool definition')
            try:
                Draft202012Validator.check_schema(tool['inputSchema'])
            except SchemaError as exc:
                raise MCPError('Invalid JSON Schema for tool '+name) from exc
            names.add(name)
        resource_uris=set()
        for resource in self.inventory['resources']:
            uri=resource.get('uri')
            if not isinstance(uri,str) or not uri or not isinstance(resource.get('name'),str) or not resource['name']:
                raise MCPError('Invalid resource definition')
            if uri in resource_uris:
                raise MCPError('Duplicate resource URI')
            resource_uris.add(uri)
        template_uris=set()
        for template in self.inventory['resourceTemplates']:
            uri=template.get('uriTemplate')
            if not isinstance(uri,str) or not uri or not isinstance(template.get('name'),str) or not template['name']:
                raise MCPError('Invalid resource template definition')
            if uri in template_uris:
                raise MCPError('Duplicate resource template URI')
            template_uris.add(uri)
        prompt_names=set()
        for prompt in self.inventory['prompts']:
            name=prompt.get('name')
            if not isinstance(name,str) or not name or name in prompt_names:
                raise MCPError('Invalid or duplicate prompt definition')
            prompt_names.add(name)
            arguments=prompt.get('arguments',[])
            if not isinstance(arguments,list):
                raise MCPError('Invalid prompt argument list')
            argument_names=set()
            for argument in arguments:
                if (not isinstance(argument,dict) or not isinstance(argument.get('name'),str)
                        or not argument['name'] or argument['name'] in argument_names
                        or ('required' in argument and not isinstance(argument['required'],bool))):
                    raise MCPError('Invalid prompt argument definition')
                argument_names.add(argument['name'])
        self.coverage['checks']['discovery']='completed'
        self.coverage['checks']['inventory_validation']='completed'

    def _probe_client(self, invalid_token=False):
        session=requests.Session()
        session.trust_env=False  # prevent netrc credentials during an anonymous probe
        session.verify=getattr(self.session,'verify',True)
        session.proxies.update(getattr(self.session,'proxies',{}))
        if invalid_token:
            session.headers['Authorization']='Bearer apiscan-invalid-token'
        return MCPAuditor(session,self.url,timeout=self.timeout,version=self.version,max_pages=self.max_pages)

    def authentication_checks(self):
        for label,invalid in [('anonymous_discovery',False),('invalid_bearer',True)]:
            probe=self._probe_client(invalid)
            try:
                init=probe.initialize(allow_denied=True)
                if init.get('denied'):
                    self.coverage['checks'][label]='rejected'
                else:
                    probe.discover(allow_denied=True)
                    count=len(probe.inventory['tools'])
                    self.coverage['checks'][label]='discovery_accessible'
                    self._issue('Observation: MCP discovery accessible '+('with an invalid bearer token' if invalid else 'without authentication')+
                        '; public-access policy and per-tool permissions are unverified.',tool_count=count)
            except MCPDenied:
                self.coverage['checks'][label]='rejected'
            except MCPError:
                self.coverage['checks'][label]='inconclusive'
            finally:
                self.coverage['started']+=probe.coverage['started']
                self.coverage['completed']+=probe.coverage['completed']
                self.coverage['failed']+=probe.coverage['failed']
                self.diagnostics.extend(probe.diagnostics)
                if self.coverage['checks'].get(label)=='inconclusive' and not probe.diagnostics:
                    self._diagnostic(label,'Incomplete authentication probe')
                probe.session.close()

    def origin_check(self):
        try:
            self.rpc("ping")
            result=self.rpc('ping',headers={'Origin':'https://apiscan-untrusted.invalid'},allow_denied=True)
            if result.get('denied'):
                self.coverage['checks']['origin']='rejected' if result['status']==403 else 'inconclusive'
                if result['status']!=403:
                    self._diagnostic('origin','Origin probe denied by authentication; Origin validation unverified')
            else:
                self.coverage['checks']['origin']='accepted'
                self._issue('MCP accepted a ping request carrying an untrusted Origin; verify server-side Origin allowlisting and DNS-rebinding protections.','Low')
                response_headers={name.lower():value for name,value in self.last_response_headers.items()}
                allow_origin=response_headers.get('access-control-allow-origin','').strip()
                allow_credentials=response_headers.get('access-control-allow-credentials','').strip().lower()=='true'
                untrusted_origin='https://apiscan-untrusted.invalid'
                if allow_origin in ('*',untrusted_origin):
                    severity='Medium' if allow_credentials and allow_origin==untrusted_origin else 'Low'
                    self._issue('MCP CORS response allows the untrusted test origin'+
                        (' with credentials enabled' if allow_credentials else '')+
                        '; review the allowed-origin policy.',severity)
                    self.coverage['checks']['cors']='untrusted_origin_allowed'
                else:
                    self.coverage['checks']['cors']='not_observed'
        except MCPError:
            self.coverage['checks']['origin']='inconclusive'

    def call_selected(self,calls):
        from jsonschema import Draft202012Validator
        from referencing import Registry
        def deny_external_reference(uri):
            raise MCPError('External JSON Schema retrieval is disabled')
        registry=Registry(retrieve=deny_external_reference)
        tools={tool['name']:tool for tool in self.inventory['tools']}
        # Validate the whole plan before executing the first call.
        for call in calls:
            if call['name'] not in tools:
                raise MCPError('Selected tool was not discovered')
            schema=tools[call['name']]['inputSchema']
            pending=[schema]
            while pending:
                node=pending.pop()
                if isinstance(node,dict):
                    for key,value in node.items():
                        if key in ('$ref','$dynamicRef') and isinstance(value,str) and not value.startswith('#'):
                            raise MCPError('Remote JSON Schema references are not fetched')
                        pending.append(value)
                elif isinstance(node,list):
                    pending.extend(node)
            Draft202012Validator.check_schema(schema)
            Draft202012Validator(schema,registry=registry).validate(call['arguments'])
        for call in calls:
            result=self.rpc('tools/call',call)
            if (not isinstance(result.get('content'),list)
                    or any(not isinstance(item,dict) or not isinstance(item.get('type'),str)
                           for item in result['content'])
                    or ('isError' in result and not isinstance(result['isError'],bool))
                    or ('structuredContent' in result and not isinstance(result['structuredContent'],dict))):
                raise MCPError('Invalid tools/call result')
            self.coverage['tool_calls']+=1
            self._issue('Observation: explicitly selected MCP tool '+call['name']+' returned '+
                ('an application error' if result.get('isError') else 'a result')+'; authorization and side effects require review.')
            # Never retain tool output: it may contain secrets or executable-looking instructions.

    def read_selected(self,selections):
        resources={item.get('uri'):item for item in self.inventory['resources']
                   if isinstance(item.get('uri'),str)}
        prompts={item.get('name'):item for item in self.inventory['prompts']
                 if isinstance(item.get('name'),str)}
        planned=[]
        seen=set()
        for selection in selections:
            if selection['type']=='resource':
                uri=selection['uri']
                if uri not in resources:
                    raise MCPError('Selected resource was not discovered')
                key=('resource',uri)
                planned.append(('resource',uri,{}))
            else:
                name=selection['name']
                prompt=prompts.get(name)
                if prompt is None:
                    raise MCPError('Selected prompt was not discovered')
                arguments=selection['arguments']
                definitions=prompt.get('arguments',[])
                if not isinstance(definitions,list):
                    raise MCPError('Invalid discovered prompt arguments')
                allowed=set()
                required=set()
                for definition in definitions:
                    if not isinstance(definition,dict) or not isinstance(definition.get('name'),str):
                        raise MCPError('Invalid discovered prompt argument definition')
                    argument_name=definition['name']
                    if argument_name in allowed:
                        raise MCPError('Duplicate discovered prompt argument')
                    allowed.add(argument_name)
                    if definition.get('required') is True:
                        required.add(argument_name)
                if set(arguments)-allowed or required-set(arguments):
                    raise MCPError('Selected prompt arguments do not match its discovered definition')
                key=('prompt',name)
                planned.append(('prompt',name,arguments))
            if key in seen:
                raise MCPError('Duplicate selected MCP read')
            seen.add(key)

        # Validate the complete selection before issuing any read requests.
        for kind,name,arguments in planned:
            if kind=='resource':
                result=self.rpc('resources/read',{'uri':name})
                contents=result.get('contents')
                if not isinstance(contents,list) or any(
                        not isinstance(item,dict) or not isinstance(item.get('uri'),str)
                        or (('text' in item)==('blob' in item))
                        or ('text' in item and not isinstance(item['text'],str))
                        or ('blob' in item and not isinstance(item['blob'],str))
                        for item in contents):
                    raise MCPError('Invalid resources/read result')
                self.coverage['resource_reads']+=1
                self._issue('Observation: explicitly selected MCP resource was read; returned '+
                    str(len(contents))+' content item(s). Content was not retained.')
            else:
                result=self.rpc('prompts/get',{'name':name,'arguments':arguments})
                messages=result.get('messages')
                if not isinstance(messages,list) or any(
                        not isinstance(item,dict) or not isinstance(item.get('role'),str)
                        or item.get('role') not in ('user','assistant')
                        or not isinstance(item.get('content'),dict)
                        or not isinstance(item['content'].get('type'),str) for item in messages):
                    raise MCPError('Invalid prompts/get result')
                self.coverage['prompt_gets']+=1
                self._issue('Observation: explicitly selected MCP prompt was retrieved; returned '+
                    str(len(messages))+' message(s). Content was not retained.')

    def scan(self,calls=None,reads=None):
        try:
            self.initialize()
            self.discover()
        except Exception as exc:
            if not self.diagnostics:
                self._diagnostic('discovery',type(exc).__name__+': '+str(exc))
        else:
            if urlsplit(self.url).scheme=='http':
                self._issue('MCP endpoint uses plaintext HTTP; transport confidentiality is absent.','Medium')
            self.origin_check()
            self.authentication_checks()
            if reads:
                try:
                    self.read_selected(reads)
                except Exception as exc:
                    self._diagnostic('selected_resource_prompt_reads',type(exc).__name__)
            if calls:
                try:
                    self.call_selected(calls)
                except Exception as exc:
                    self._diagnostic('selected_tool_calls',type(exc).__name__)
        self.coverage['tools_discovered']=len(self.inventory['tools'])
        self.coverage['resources_discovered']=len(self.inventory['resources'])
        self.coverage['resource_templates_discovered']=len(self.inventory['resourceTemplates'])
        self.coverage['prompts_discovered']=len(self.inventory['prompts'])
        self.coverage['diagnostics']=len(self.diagnostics)
        self.coverage['state']='incomplete' if self.diagnostics else 'completed'
        if not calls:
            self.coverage['unsupported_tests'].append('tool execution not selected')
        if not reads:
            self.coverage['unsupported_tests'].append('resource and prompt reads not selected')
        return self.issues

    def save(self,directory):
        directory=Path(directory);(directory/'log').mkdir(parents=True,exist_ok=True)
        for name,data in [('mcp_inventory.json',self.inventory),('log/coverage_mcp.json',self.coverage),
                          ('log/telemetry_mcp.json',self.diagnostics)]:
            (directory/name).write_text(json.dumps(data,indent=2,ensure_ascii=False),encoding='utf-8')


def load_calls(path):
    if not path:
        return None
    path=Path(path)
    if path.stat().st_size>65536:
        raise ValueError('MCP calls file exceeds 64 KiB')
    calls=json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(calls,list) or not 1<=len(calls)<=20:
        raise ValueError('MCP calls file must contain 1 to 20 explicit calls')
    for call in calls:
        if not isinstance(call,dict) or set(call)!={'name','arguments'} or not isinstance(call['name'],str) or not isinstance(call['arguments'],dict):
            raise ValueError('Every MCP call requires name and arguments only')
    return calls


def load_reads(path):
    if not path:
        return None
    path=Path(path)
    if path.stat().st_size>65536:
        raise ValueError('MCP reads file exceeds 64 KiB')
    selections=json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(selections,list) or not 1<=len(selections)<=20:
        raise ValueError('MCP reads file must contain 1 to 20 explicit selections')
    seen=set()
    for selection in selections:
        if not isinstance(selection,dict):
            raise ValueError('Every MCP read selection must be an object')
        kind=selection.get('type')
        if kind=='resource':
            if set(selection)!={'type','uri'} or not isinstance(selection['uri'],str) or not selection['uri'] or len(selection['uri'])>4096:
                raise ValueError('Resource selections require type and a URI of at most 4096 characters')
            key=(kind,selection['uri'])
        elif kind=='prompt':
            if set(selection)!={'type','name','arguments'} or not isinstance(selection['name'],str) or not selection['name'] or len(selection['name'])>256 or not isinstance(selection['arguments'],dict):
                raise ValueError('Prompt selections require type, name and an arguments object')
            key=(kind,selection['name'])
        else:
            raise ValueError('MCP read selection type must be resource or prompt')
        if key in seen:
            raise ValueError('Duplicate MCP read selection')
        seen.add(key)
    return selections


def run_mcp_mode(args,session,directory,db,run_id):
    from report_utils import HTMLReportGenerator
    from build_review import build_review
    if db is None:
        raise MCPError('Evidence database is required to generate MCP review and coverage')
    calls=load_calls(getattr(args,'mcp_calls_file',None))
    reads=load_reads(getattr(args,'mcp_reads_file',None))
    if calls:
        print('Executing '+str(len(calls))+' explicitly selected MCP tool calls; arguments and results will not be exported.')
    if reads:
        print('Reading '+str(len(reads))+' explicitly selected MCP resources/prompts; content will not be exported.')
    auditor=MCPAuditor(session,args.url,timeout=args.timeout,version=args.mcp_version,max_pages=args.mcp_max_pages)
    issues=auditor.scan(calls,reads)
    auditor.save(directory)
    manifest=dict(selected=['MCP'],modules=[dict(audit='MCP',state=auditor.coverage['state'],findings=len(issues))],
                  note=auditor.coverage['note'])
    (Path(directory)/'log'/'scan_modules.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    HTMLReportGenerator(issues=issues,scanner='MCP Streamable HTTP audit',base_url=args.url).save(Path(directory)/'api_mcp_report.html')
    (Path(directory)/'module_reports.html').write_bytes((Path(directory)/'api_mcp_report.html').read_bytes())
    db.store_issues('MCP',issues,base_url=args.url)
    build_review(db_path=db.path,out_path=Path(directory)/'review.html',run_id=run_id)
    print('MCP '+auditor.coverage['state']+' - '+str(len(issues))+' findings; '+
        str(auditor.coverage['tools_discovered'])+' tools, '+
        str(auditor.coverage['resources_discovered'])+' resources, '+
        str(auditor.coverage['prompts_discovered'])+' prompts discovered')
    print('MCP requests: '+str(auditor.coverage['completed'])+'/'+str(auditor.coverage['started'])+' completed; diagnostics: '+str(auditor.coverage['diagnostics']))
    for diagnostic in auditor.diagnostics[:3]:
        print('MCP diagnostic: '+str(diagnostic.get('phase',''))+' - '+str(diagnostic.get('error',''))[:240])
    print('MCP inventory: '+str(Path(directory)/'mcp_inventory.json'))
    print('Review: '+str(Path(directory)/'review.html'))
    print('Combined report: '+str(Path(directory)/'combined_report.html'))
    return auditor.coverage['state']=='completed'
