"""Runtime contract for the portal API."""
from copy import deepcopy
from .permissions import JOB_TARGETS

def string(description='',limit=256,**extra):return {'type':'string','maxLength':limit,'description':description,**extra}
def refid():return {'type':['string','null'],'description':'Internal inventory ID. An empty value is allowed only for an optional relationship.'}
def request(properties,required=()):
    for name in required:
        field=properties[name]
        if field.get('type')==['string','null']:field['type']='string'
        if field.get('type')=='string':field.setdefault('minLength',1)
    return {'type':'object','properties':properties,'required':list(required)}

schemas={
 'DeviceCreate':request({'name':string(),'kind':{'type':'string','enum':['gateway','simbank']},'model':string(),'firmware':string(),'host':string(),'serial':string(),'capacity':{'type':'integer','minimum':1,'maximum':256,'default':16},'group_id':refid(),'secret_ref':string('Secret reference, not the key value.')},['name','kind']),
 'SIMCreate':request({'label':string(),'iccid':string('Empty or18–22digits.',pattern='^([0-9]{18,22})?$'),'imsi':string('Empty or5–15digits.',pattern='^([0-9]{5,15})?$'),'phone':string(),'operator':string(),'group_id':refid(),'slot_id':refid()},['label']),
 'BindingCreate':request({'sim_id':refid(),'line_id':refid()},['sim_id','line_id']),
 'MessageCreate':request({'line_id':refid(),'recipient':string(pattern='^\\+?[0-9]{3,20}$'),'text':string('At most3000 UTF-8bytes, not only characters.',3000)},['line_id','recipient','text']),
 'USSDCreate':request({'line_id':refid(),'command':string('No CR/LF/NUL.',512)},['line_id','command']),
 'RemoteCreate':request({'device_id':refid()},['device_id']),
 'ConfigCreate':request({'device_id':refid(),'name':string(),'text':string('KEY=value. Saves a redacted preview, not a raw backup.',500000)},['device_id','name','text']),
 'GroupCreate':request({'name':string(),'description':string(limit=2000)},['name']),
 'ScheduleCreate':request({'name':string(),'group_id':refid(),'timezone':string(default='Europe/Moscow'),'interval_minutes':{'type':'integer','minimum':1,'maximum':525600,'default':60}},['name']),
 'ContactCreate':request({'name':string(),'phone':string(pattern='^\\+?[0-9]{3,20}$'),'group_id':refid()},['name','phone']),
 'TemplateCreate':request({'name':string(),'text':string(limit=3000)},['name','text']),
 'WebhookCreate':request({'name':string(),'url':string('HTTPS without userinfo. Delivery is currently disabled.',2000,format='uri')},['name','url']),
 'UserCreate':request({'username':string(limit=64),'password':string(limit=256,minLength=12,writeOnly=True),'role':{'type':'string','enum':['admin','operator','viewer'],'default':'viewer'}},['username','password']),
 'SettingsPatch':request({'portal_name':string(),'timezone':string(),'retention_days':string('A number from1to3650 as a string.',pattern='^[0-9]+$')}),
 'WirePatch':request({'wire_id':string(limit=64)},['wire_id']),
 'Login':request({'username':string(limit=64),'password':string(limit=256,writeOnly=True)},['username','password']),
 'Error':request({'error':{'type':'string'}},['error']),
 'ObjectResult':{'type':'object','properties':{'id':{'type':'string'},'job_id':{'type':'string'}}},
 'ListResult':{'type':'object','required':['items','total','offset','limit'],'properties':{'items':{'type':'array','items':{'type':'object'}},'total':{'type':'integer'},'offset':{'type':'integer'},'limit':{'type':'integer'}}},
 'UserRead':request({'id':string(),'username':string(),'role':{'type':'string','enum':['admin','operator','viewer']},'enabled':{'type':'integer','enum':[0,1]},'created_at':{'type':'string','format':'date-time'}}),
}

errors={str(n):{'description':t,'content':{'application/json':{'schema':{'$ref':'#/components/schemas/Error'}}}} for n,t in [(400,'Invalid request or missing Idempotency-Key'),(401,'No active session'),(403,'Insufficient permissions, CSRF, or Origin'),(404,'Not found'),(409,'Uniqueness, state, or idempotency conflict'),(413,'Request size limit exceeded'),(415,'Expected application/json'),(422,'Field validation error'),(503,'Database temporarily unavailable')]}
paths={}
def operation(method,path,summary,body=None,read='object',public=False,description='',params=()):
    responses={'200':{'description':'Success','content':{'application/json':{'schema':{'$ref':'#/components/schemas/ListResult'} if read=='list' else {'type':'object'}}}},**errors}
    op={'summary':summary,'description':description,'responses':responses,'security':[] if public else [{'SessionCookie':[]}],'parameters':list(params)}
    if '{id}' in path:op['parameters'].append({'name':'id','in':'path','required':True,'schema':{'type':'string'}})
    if method in ('post','patch','delete'):
        if not public:op['parameters'].append({'name':'X-CSRF-Token','in':'header','required':True,'schema':{'type':'string'}})
        if path not in ('/api/v1/login','/api/v1/logout'):op['parameters'].append({'name':'Idempotency-Key','in':'header','required':True,'schema':{'type':'string','minLength':1,'maxLength':200}})
        op['requestBody']={'required':True,'content':{'application/json':{'schema':{'$ref':'#/components/schemas/'+body} if isinstance(body,str) else body or {'type':'object'}}}}
        if path in ['/api/v1/'+x for x in ('bindings','messages','ussd','remotes')] or path in ('/api/v1/devices/{id}/actions','/api/v1/bindings/{id}/actions'):
            responses['202']={'description':'Created a device job in waiting_adapter. It has not executed.','content':{'application/json':{'schema':{'$ref':'#/components/schemas/ObjectResult'}}}}
    paths.setdefault(path,{})[method]=op

operation('get','/health','Portal process health',public=True)
operation('post','/api/v1/login','Sign in','Login',public=True,description='At most five failed attempts per minute per IP. Returns a cookie and csrf.');paths['/api/v1/login']['post']['responses']['429']={'description':'Sign-in rate limit'}
operation('post','/api/v1/logout','Sign out',description='Deletes the current server session.')
del paths['/api/v1/logout']['post']['requestBody']
operation('get','/api/v1/me','Current account and CSRF token')
for name in ['dashboard','server','export']:operation('get','/api/v1/'+name,{'dashboard':'Overview','server':'Components and settings','export':'Inventory export without SMS content or credentials'}[name],description='Export requires admin.' if name=='export' else '')
collections=['devices','lines','slots','sims','groups','bindings','messages','ussd','remotes','configs','schedules','contacts','templates','webhooks','jobs','audit','users']
query=[{'name':n,'in':'query','schema':{'type':'integer','minimum':m,'default':v} if n in ('limit','offset') else {'type':'string'}} for n,m,v in [('q',0,''),('limit',1,200),('offset',0,0)]]
for col in collections:
    operation('get','/api/v1/'+col,'List '+col,read='list',params=query,description='limit is capped at500. Filters device_id,line_id,sim_id,direction,kind,status apply where the field exists. Users require admin. SMS bodies are hidden from viewer.')
    operation('get','/api/v1/'+col+'/{id}','Get '+col)
for col,model in {'devices':'DeviceCreate','sims':'SIMCreate','groups':'GroupCreate','bindings':'BindingCreate','messages':'MessageCreate','ussd':'USSDCreate','remotes':'RemoteCreate','configs':'ConfigCreate','schedules':'ScheduleCreate','contacts':'ContactCreate','templates':'TemplateCreate','webhooks':'WebhookCreate','users':'UserCreate'}.items():
    operation('post','/api/v1/'+col,'Create '+col,model,description='Admin changes inventory. Operator and admin can use bindings/messages/ussd/remotes. Device operations remain waiting_adapter. Schedules/webhooks are created disabled.')
for col,actions in {'devices':['enable','disable','reboot','config_backup'],'sims':['enable','disable'],'users':['enable','disable'],'bindings':['release'],'jobs':['cancel']}.items():
    props={'action':{'type':'string','enum':actions}}
    required=['action']
    if col=='bindings':props['expected_generation']={'type':'integer','minimum':1};required.append('expected_generation')
    operation('post','/api/v1/'+col+'/{id}/actions','Action on '+col,request(props,required),description='cancel is available before dispatch except for SIM binding jobs. A binding release only creates release_requested; the reservation remains until controller confirmation.')
operation('patch','/api/v1/lines/{id}','Change Wire ID','WirePatch',description='Admin only.')
operation('patch','/api/v1/settings','Change settings','SettingsPatch',description='Admin only. Saves the retention policy without executing cleanup.')
BASELINE=deepcopy({'openapi':'3.1.0','info':{'title':'GoIP Control — implemented API','version':'0.2.0','description':'Development server. Device adapters are not connected. Future endpoints are excluded from this contract.'},'servers':[{'url':'http://127.0.0.1:8080'}],'paths':paths,'components':{'securitySchemes':{'SessionCookie':{'type':'apiKey','in':'cookie','name':'goip_session'}},'schemas':schemas}})

schemas['DeviceCreate']['properties'].update(site_id=refid(), profile_id=refid())
schemas['SIMCreate']['properties']['source_id'] = refid()
schemas.update({
    'SiteCreate': request({
        'name': string(), 'group_id': refid(), 'country': string(limit=2, pattern='^[A-Z]{2}$'),
        'timezone': string('IANA time zone.'),
    }, ('name', 'group_id', 'country', 'timezone')),
    'DeviceProfileCreate': request({
        'code': string(limit=64), 'revision': {'type': 'integer', 'minimum': 1, 'default': 1},
        'device_kind': {'type': 'string', 'enum': ['gateway', 'simbank']},
        'model': string(), 'firmware': string(),
        'evidence_kind': {'type': 'string', 'enum': ['unknown', 'static', 'synthetic', 'hardware']},
        'evidence_ref': string('Required when the evidence kind is specified and is not unknown.'),
        'capabilities': {'type': 'array', 'maxItems': len(JOB_TARGETS),
                         'items': {'type': 'string', 'enum': list(JOB_TARGETS)}},
    }, ('code', 'device_kind', 'model', 'firmware')),
    'SIMSourceCreate': request({
        'name': string(), 'kind': {'type': 'string', 'enum': ['pcsc_reader', 'software_sim']},
        'group_id': refid(), 'site_id': refid(),
    }, ('name', 'kind', 'group_id')),
    'DeviceAssignment': request({'group_id': refid(), 'site_id': refid(), 'profile_id': refid(),
                                 'model': string(), 'firmware': string()}),
    'SIMAssignment': request({'group_id': refid(), 'source_id': refid()}),
    'SitePatch': request({'name': string(), 'country': string(limit=2, pattern='^[A-Z]{2}$'), 'timezone': string()}),
    'SIMSourcePatch': request({'name': string(), 'enabled': {'type': 'boolean'}, 'site_id': refid()}),
    'GroupMembership': request({'user_id': refid(), 'action': {'type': 'string', 'enum': ['grant', 'revoke']}},
                               ('user_id', 'action')),
})
for name in ('DeviceAssignment', 'SIMAssignment', 'SitePatch', 'SIMSourcePatch'):
    schemas[name].update(minProperties=1, additionalProperties=False)
for resource, schema in (('sites', 'SiteCreate'), ('device-profiles', 'DeviceProfileCreate'), ('sim-sources', 'SIMSourceCreate')):
    path = '/api/v1/' + resource
    operation('get', path, 'List ' + resource, read='list', params=query, description='Group scope applies to sites and SIM sources.')
    operation('get', path + '/{id}', 'Get inventory record')
    operation('post', path, 'Create inventory record', schema, description='Admin only.')
operation('patch', '/api/v1/devices/{id}', 'Update the device identity or assignment', 'DeviceAssignment', description='Admin only.')
operation('patch', '/api/v1/sims/{id}', 'Assign a group or SIM source', 'SIMAssignment', description='Admin only.')
operation('patch', '/api/v1/sites/{id}', 'Update site metadata', 'SitePatch', description='Admin only.')
operation('patch', '/api/v1/sim-sources/{id}', 'Update a standalone SIM source', 'SIMSourcePatch', description='Admin only.')
operation('get', '/api/v1/groups/{id}/memberships', 'List user IDs in a group', description='Admin only.')
operation('post', '/api/v1/groups/{id}/memberships', 'Grant or revoke group membership', 'GroupMembership', description='Admin only.')
operation('get', '/api/v1/jobs/{id}/attempts', 'List fenced job attempts', description='Group scope applies to the job target.')
schemas['RemoteLabLease'] = request({
    'ttl_seconds': {'type': 'integer', 'minimum': 15, 'maximum': 300, 'default': 120},
    'idle_seconds': {'type': 'integer', 'minimum': 5, 'maximum': 300,
                     'description': 'Defaults to the smaller of 30 seconds and ttl_seconds.'},
})
schemas['RemoteLabLease']['additionalProperties'] = False
operation('get', '/api/v1/remotes/{id}/lease', 'Inspect a remote web lease',
          description='The request owner or an administrator with device access can inspect the lease.')
operation('post', '/api/v1/remotes/{id}/lease', 'Issue a remote web lease', 'RemoteLabLease',
          description='Requires the caller to own a pending remote.open job. Native access requires a configured '
                      'RADMIN registration. The laboratory requires an enabled synthetic profile. The one-time '
                      'grant is returned separately from the device URL.')
operation('post', '/api/v1/remotes/{id}/revoke', 'Revoke a remote web lease',
          request({}), description='Closes the authorized lease and prevents another web connection.')

plmn_field = {'type':'string','pattern':'^[0-9]{5,6}$'}
plmn_list = {'type':'array','maxItems':500,'items':plmn_field}
network_filters = [{'name':name,'in':'query','schema':schema} for name,schema in (
    ('domain',{'type':'string','enum':['CS','PS','EPS','unspecified'],'default':'CS'}),
    ('site_id',{'type':'string'}), ('home_plmn',plmn_field), ('serving_plmn',plmn_field),
    ('roaming',{'type':'string','enum':['home','roaming','unknown','conflict']}),
)]
cursor_field = {'type':'integer','minimum':0}
schemas['RoamingPolicy'] = request({
    'mode':{'type':'string','enum':['allowed','prohibited','observe']},'home_plmns':plmn_list,
    'serving_plmns':plmn_list,'on_unknown':{'type':'string','enum':['block','observe']},
}, ('mode',))
schemas['SubscriptionEvidence'] = request({
    'mnc_length':{'type':['integer','null'],'enum':[2,3,None]},'source':string(),
    'equivalent_home_plmns':plmn_list,'spn':string(limit=64),'gid1':string(limit=64),'gid2':string(limit=64),
}, ('source',))
schemas['SIMNetworkConfig'] = request({'evidence':{'$ref':'#/components/schemas/SubscriptionEvidence'},
                                       'policy':{'$ref':'#/components/schemas/RoamingPolicy'}})
schemas['OperatorRegistry'] = request({
    'source':string(), 'complete_mcc':{'type':'array','items':{'type':'string','pattern':'^[0-9]{3}$'}},
    'networks':{'type':'array','maxItems':5000,'items':request(
        {'plmn':plmn_field,'name':string(),'source':string(),'operator_id':string(),
         'country':{'type':['string','null'],'pattern':'^[A-Z]{2}$'}},('plmn','name','source'))},
    'mvno_rules':{'type':'array','maxItems':5000,'items':request(
        {'plmn':plmn_field,'brand':string(),'operator_id':string(),'source':string(),
         'priority':{'type':'integer','minimum':0,'maximum':1000},
         'match':request({name:string(limit=64) for name in ('imsi_prefix','iccid_prefix','spn','gid1','gid2')})},
        ('plmn','brand','operator_id','source','priority','match'))},
}, ('source','networks'))
line_status_description = (
    'The PostgreSQL response includes GSM state, raw RSSI, serving operator, cell information, and GPRS attachment from '
    'the latest authenticated SMS keepalive. If the assigned SIM has no matching report from the current card exchange, '
    'gsm_state is awaiting_sim_report and radio fields and last_seen are null. '
    'remote_sim_path describes the current assignment for users who can see it. '
    'gateway_sim_state shows the current Remote SIM TCP connection state or the freshness of the last UDP registration. '
    'gateway_sim_wire_id and gateway_sim_seen_at identify the enrolled line and the last accepted registration time.'
)
for line_path in ('/api/v1/lines', '/api/v1/lines/{id}'):
    line_read = paths[line_path]['get']
    line_read['description'] = (line_read['description'] + ' ' + line_status_description).strip()
operation('get','/api/v1/lines/{id}/network','Current network observations',
          description='gateway_report gives the GSM state and report time from the SMS keepalive. '
          'A fresh gateway report can supply CS status registered with roaming unknown. '
          'A pending SIM assignment has gsm_state awaiting_sim_report and a null report time.')
operation('get','/api/v1/lines/{id}/network/history','Network observation history',params=[
    {'name':'before','in':'query','schema':cursor_field},
    {'name':'raw','in':'query','schema':{'type':'integer','enum':[0,1]},'description':'Admin only.'},
])
operation('get','/api/v1/sims/{id}/operator-resolution','Resolve home PLMN and subscription brand')
operation('post','/api/v1/sims/{id}/network-config','Save SIM evidence or roaming policy','SIMNetworkConfig')
operation('post','/api/v1/groups/{id}/roaming-policy','Create a group roaming policy revision','RoamingPolicy')
operation('get','/api/v1/network/operator-registry','Inspect the operator registry',description='Admin only.')
operation('post','/api/v1/network/operator-registry','Publish an operator registry revision','OperatorRegistry',
          description='Admin only. Supply sources and identify any complete MCC coverage explicitly.')
operation('get','/api/v1/network/summary','Summarize one registration domain',
          description='Counts are for the filtered lines. Each gateway_report gives the GSM state and SMS keepalive time.',
          params=network_filters + [{'name':name,'in':'query','schema':cursor_field} for name in ('limit','offset')])
operation('get','/api/v1/network/export','Export the scoped network summary as CSV',params=network_filters)
paths['/api/v1/network/export']['get']['responses']['200']['content'] = {'text/csv':{'schema':{'type':'string'}}}
operation('get','/api/v1/network/events','List scoped network outbox events',
          params=[{'name':'after','in':'query','schema':cursor_field}])
schemas['SIMLabStatus'] = request({
    'binding_id': string(), 'synthetic': {'const': True}, 'generation': {'type': 'integer', 'minimum': 1},
    'phase': {'type': 'string', 'enum': ['unobserved', 'awaiting_report', 'waiting_reset', 'reset_pending',
                                        'ready', 'exchanging', 'unknown', 'detached', 'released']},
    'echoed': {'type': 'boolean'}, 'card_epoch': {'type': 'integer', 'minimum': 0},
    'exchange_epoch': {'type': 'integer', 'minimum': 0},
}, ('binding_id', 'synthetic', 'generation', 'phase'))
operation('get','/api/v1/bindings/{id}/sim-lab','Inspect the synthetic SIM binding controller',
          description='Reports the lab phase within the binding scope. Manager echo and local epochs are available after lab dispatch.')
paths['/api/v1/bindings/{id}/sim-lab']['get']['responses']['200']['content']['application/json']['schema'] = {
    '$ref': '#/components/schemas/SIMLabStatus',
}
schemas['SIMBankSlotState'] = request({
    'slot_id': string(), 'synthetic': {'type': 'boolean'}, 'identified': {'type': 'boolean'},
    'presence': {'type': 'string', 'enum': ['present', 'absent', 'unknown']},
    'power': {'type': 'string', 'enum': ['on', 'off', 'unknown']},
    'source_epoch': {'type': 'integer', 'minimum': 1}, 'observed_at': {'type': ['string', 'null'], 'format': 'date-time'},
    'iccid': {'type': ['string', 'null']}, 'imsi': {'type': ['string', 'null']}, 'phone': {'type': ['string', 'null']},
    'observation_source': {'enum': ['remote_sim', 'radmin', None]},
    'saved_identifiers': {'type': 'array', 'items': {'enum': ['iccid', 'imsi', 'phone']}},
    'remote_sim_seen_at': {'type': ['string', 'null'], 'format': 'date-time'},
    'remote_sim_status': {'enum': ['not_configured', 'waiting_registration', 'online', 'recent_udp', 'offline']},
}, ('slot_id', 'synthetic', 'identified', 'presence', 'power'))
operation('get','/api/v1/slots/{id}/card','Inspect card presence and power',
          description='Returns the latest scoped SMBT32 observation or current lab evidence. Viewers cannot read IMSI or ICCID.')
for path in ('/api/v1/slots', '/api/v1/slots/{id}'):
    paths[path]['get']['description'] += (
        ' An SMBT32 observation adds card data and its source. Remote SIM status and last registration are separate fields.'
        ' For a slot with an inventory card, assignment_available uses the same rule as the SIM list.'
        ' Saved identifiers are marked for authorized users.'
    )
paths['/api/v1/slots/{id}/card']['get']['responses']['200']['content']['application/json']['schema'] = {
    '$ref': '#/components/schemas/SIMBankSlotState',
}
schemas['PcscAgentStatus'] = request({
    'id': string(), 'group_id': string(), 'os': {'type': ['string', 'null'], 'enum': ['windows', 'linux', None]},
    'connection_epoch': {'type': 'integer', 'minimum': 0}, 'last_seen': {'type': ['string', 'null'], 'format': 'date-time'},
    'connected': {'type': 'boolean'}, 'revoked': {'type': 'boolean'},
}, ('id', 'group_id', 'os', 'connection_epoch', 'last_seen', 'connected', 'revoked'))
schemas['PcscReaderStatus'] = request({
    'id': string(), 'agent_id': string(), 'source_id': string(), 'card_epoch': {'type': 'integer', 'minimum': 0},
    'state': {'type': 'string', 'enum': ['unknown', 'unavailable', 'needs_approval', 'empty', 'present']},
    'identified': {'type': 'boolean'},
}, ('id', 'agent_id', 'source_id', 'card_epoch', 'state', 'identified'))
for route, summary, schema in (
    ('pcsc-agents', 'List enrolled PC/SC agents in scope', 'PcscAgentStatus'),
    ('pcsc-readers', 'List configured PC/SC readers in scope', 'PcscReaderStatus'),
):
    path = '/api/v1/' + route
    operation('get', path, summary, description='Returns metadata for inventory and laboratory verification.')
    paths[path]['get']['responses']['200']['content']['application/json']['schema'] = request({
        'items': {'type': 'array', 'items': {'$ref': f'#/components/schemas/{schema}'}},
    }, ('items',))

softsim_template = {'type': 'string', 'enum': ['gsm-milenage-v1', 'usim-aka-v1']}
softsim_version = {'type': 'integer', 'minimum': 1}
softsim_credential = {'type': 'string', 'pattern': '^[0-9a-fA-F]{32}$', 'writeOnly': True}
softsim_access = 'Administrator only. Use HTTPS.'
softsim_imsi = {'type': 'string', 'pattern': '^[0-9]{5,15}$'}
softsim_iccid = {'type': 'string', 'pattern': '^[0-9]{18,20}$'}
softsim_smsc = {'type': 'string', 'pattern': '^([+][1-9][0-9]{2,14})?$',
                'description': 'Default SMS service centre in international format. An empty string leaves it unset.'}
softsim_mnc_length = {'type': ['integer', 'null'], 'enum': [2, 3, None],
                      'description': 'Optional. Null uses a unique catalog match, if available.'}
schemas['SoftSIMCreate'] = request({
    'label': string(), 'group_id': refid(), 'template': softsim_template,
    'imsi': softsim_imsi, 'iccid': softsim_iccid, 'msisdn': string(), 'smsc': softsim_smsc,
    'mnc_length': softsim_mnc_length,
    'mcc': {'type': 'string', 'pattern': '^[0-9]{3}$', 'deprecated': True},
    'mnc': {'type': 'string', 'pattern': '^[0-9]{2,3}$', 'deprecated': True},
    'ki': softsim_credential, 'opc': softsim_credential,
    'enabled': {'type': 'boolean', 'default': False},
    'initial_sqn': {'type': 'string', 'pattern': '^[0-9a-fA-F]{12}$', 'writeOnly': True,
                    'description': 'Optional for USIM. The initial value is 0 if you omit this field.'},
}, ('label', 'template', 'imsi', 'iccid', 'ki', 'opc'))
schemas['SoftSIMCreate']['dependentRequired'] = {'mcc': ['mnc'], 'mnc': ['mcc']}
schemas['SoftSIMCreate']['allOf'] = [{
    'if': {'properties': {'template': {'const': 'gsm-milenage-v1'}}},
    'then': {'not': {'required': ['initial_sqn']}},
}]
schemas['SoftSIMCredentials'] = request({'expected_revision': softsim_version, 'ki': softsim_credential,
                                         'opc': softsim_credential}, ('expected_revision', 'ki', 'opc'))
schemas['SoftSIMWriteResult'] = request({'id': string(), 'revision': softsim_version}, ('id', 'revision'))
schemas['SoftSIMEdit'] = request({'expected_revision': softsim_version, 'label': string(), 'group_id': refid(),
                                 'imsi': softsim_imsi, 'iccid': softsim_iccid, 'msisdn': string(), 'smsc': softsim_smsc,
                                 'mnc_length': softsim_mnc_length, 'ki': softsim_credential,
                                 'opc': softsim_credential}, ('expected_revision',))
schemas['SoftSIMRemove'] = request({'expected_revision': softsim_version}, ('expected_revision',))
schemas['SoftSIMAction'] = request({'expected_revision': softsim_version,
                                    'action': {'type': 'string', 'enum': ['enable', 'disable']}},
                                   ('expected_revision', 'action'))
softsim_card_fields = {
    'id': string(), 'source_id': string(), 'label': string(), 'group_id': refid(), 'template': softsim_template,
    'imsi': {'type': 'string'}, 'iccid': {'type': 'string'}, 'msisdn': {'type': 'string'}, 'smsc': softsim_smsc,
    'home_country': {'type': ['string', 'null']}, 'home_operator': {'type': ['string', 'null']},
    'line_id': refid(), 'serving_operator': {'type': ['string', 'null']},
    'binding_state': string(), 'registration_state': string(),
    'mnc_length': {'type': ['integer', 'null'], 'enum': [2, 3, None]},
    'algorithm': {'type': 'string', 'enum': ['gsm-milenage', 'milenage-aka']}, 'atr': string(limit=66),
    'revision': softsim_version, 'credential_version': softsim_version, 'credentials_set': {'const': True},
    'created_at': {'type': 'string', 'format': 'date-time'}, 'enabled': {'type': 'boolean'}, 'admission': {'const': 'not_admitted'},
}
schemas['SoftSIMProfile'] = request(softsim_card_fields)
schemas['SoftSIMProfile']['required'] = list(softsim_card_fields)
schemas['VirtualCardTemplate'] = request({
    'id': softsim_template, 'revision': softsim_version, 'algorithm': softsim_card_fields['algorithm'],
    'atr': string(), 'transport': {'const': 'T=0'}, 'admission': {'const': 'not_admitted'},
}, ('id', 'revision', 'algorithm', 'atr', 'transport', 'admission'))
operation('get', '/api/v1/software-sims', 'List SoftSIM profiles', params=[
    {'name': name, 'in': 'query', 'schema': cursor_field} for name in ('limit','offset')
])
operation('post', '/api/v1/software-sims', 'Create a SoftSIM profile', 'SoftSIMCreate', description=softsim_access)
operation('get', '/api/v1/software-sims/{id}', 'Read SoftSIM profile metadata')
operation('patch', '/api/v1/software-sims/{id}', 'Edit a SoftSIM profile', 'SoftSIMEdit', description=softsim_access)
operation('delete', '/api/v1/software-sims/{id}', 'Remove a SoftSIM profile from inventory', 'SoftSIMRemove', description=softsim_access)
operation('post', '/api/v1/software-sims/{id}/credentials', 'Replace SoftSIM credentials', 'SoftSIMCredentials',
          description=softsim_access + ' Disable the profile before replacing credentials.')
softsim_reveal_route = '/api/v1/software-sims/{id}/credentials/reveal'
operation('post', softsim_reveal_route, 'Show one SoftSIM credential',
          request({'field': {'type': 'string', 'enum': ['ki', 'opc']}, 'expected_revision': softsim_version},
                  ('field', 'expected_revision')),
          description=softsim_access + ' Access is audited. The response has Cache-Control: no-store.')
softsim_reveal = paths[softsim_reveal_route]['post']
softsim_reveal['parameters'] = [p for p in softsim_reveal['parameters'] if p['name'] != 'Idempotency-Key']
softsim_reveal['responses']['200']['content']['application/json']['schema'] = request({
    'value': {'type': 'string', 'pattern': '^[0-9a-f]{32}$'},
}, ('value',))
operation('post', '/api/v1/software-sims/{id}/actions', 'Enable or disable the SoftSIM profile', 'SoftSIMAction',
          description=softsim_access)
operation('get', '/api/v1/virtual-card-templates', 'List virtual card templates and admission status')
for method, route in (('post', '/api/v1/software-sims'), ('post', '/api/v1/software-sims/{id}/credentials'),
                      ('post', '/api/v1/software-sims/{id}/actions'), ('patch', '/api/v1/software-sims/{id}'),
                      ('delete', '/api/v1/software-sims/{id}')):
    paths[route][method]['responses']['200']['content']['application/json']['schema'] = {
        '$ref': '#/components/schemas/SoftSIMWriteResult',
    }
for route, compact in (
    ('/api/v1/software-sims', request({
        'items': {'type': 'array', 'items': {'$ref': '#/components/schemas/SoftSIMProfile'}},
        'total': cursor_field, 'limit': cursor_field, 'offset': cursor_field,
    }, ('items','total','limit','offset'))),
    ('/api/v1/software-sims/{id}', {'$ref': '#/components/schemas/SoftSIMProfile'}),
    ('/api/v1/virtual-card-templates', request({
        'items': {'type': 'array', 'items': {'$ref': '#/components/schemas/VirtualCardTemplate'}},
    }, ('items',))),
):
    paths[route]['get']['responses']['200']['content']['application/json']['schema'] = compact

subscription_revision = {'type':'integer','minimum':1}
subscription_query = {'type':'string','enum':['ussd','sms']}
schemas['BalanceQuery'] = request({'method':subscription_query},('method',))
schemas['BalanceProfileRevision'] = request({'code':string(limit=48),'expected_revision':{'type':'integer','minimum':0},
    'spec':{'type':'object','required':['plmn','method','separator','wallets','ttl_seconds','response_seconds','provenance'],
            'description':'Versioned operator profile. Each wallet has a literal label, symbol, kind, and unit.'}},
    ('code','expected_revision','spec'))
schemas['BalanceOverride'] = request({'currency':{'type':'string','pattern':'^[A-Z]{3}$'},'amount':string(limit=24),
    'seconds':{'type':'integer','minimum':60,'maximum':604800}},('currency','amount','seconds'))
schemas['ActivityPolicyCreate'] = request({'name':string(),'scope':{'type':'string','enum':['sim','group','all']},
    'subject':{'type':'string','description':'SIM or group ID. Use an empty value for the all scope.'}, 'spec':{'type':'object',
    'required':['actions'],'description':'Independent SMS and call settings, line pool, exclusions, and qualification.'}},
    ('name','scope','subject','spec'))
schemas['ActivityPolicyUpdate'] = request({'expected_revision':subscription_revision,'name':string(),
    'spec':{'type':'object','required':['actions']}},('expected_revision','name','spec'))
schemas['ActivityPolicyAction'] = request({'expected_revision':subscription_revision},('expected_revision',))
schemas['HomeFreeCallNumber'] = request({
    'home_plmn':string(limit=6,pattern='^[0-9]{5,6}$'),
    'dial':string('International number or domestic service code.',limit=16,pattern=r'^(\+[1-9][0-9]{2,14}|[0-9]{2,8})$'),
    'source_url':string('HTTPS address of the official operator page.',limit=1024,format='uri'),
    'source_note':string('Operator statement that confirms the call charge and its scope.',limit=500),
    'brand':string('Resolved MVNO operator ID.',limit=64),
    'priority':{'type':'integer','minimum':0,'maximum':1000,'default':100},
    'valid_days':{'type':'integer','minimum':1,'maximum':365,'default':365},
},('home_plmn','dial','source_url','source_note'))
schemas['RoamingFreeCallNumber'] = request({
    **schemas['HomeFreeCallNumber']['properties'],
    'serving_plmn':string(limit=6,pattern='^[0-9]{5,6}$'),
    'dial':string('International number.',limit=16,pattern=r'^\+[1-9][0-9]{2,14}$'),
    'sim_id':string('Optional SIM inventory ID. Omit to apply to the network scope.',limit=64),
},('home_plmn','serving_plmn','dial','source_note'))
for name in ('HomeFreeCallNumber','RoamingFreeCallNumber'):
    schemas[name]['additionalProperties'] = False
SIM_SUMMARY_FILTERS = [{'name':name,'in':'query','schema':{'type':'string'}} for name in (
    'q','group_id','source_id','source','site_id','gateway_id','home','serving','line_id','roaming','network','freshness','balance','balance_health','activity','policy_id',
)]
operation('get','/api/v1/sims/summary','Read the independent SIM status components',params=SIM_SUMMARY_FILTERS+[
    {'name':name,'in':'query','schema':cursor_field} for name in ('limit','offset')])
operation('get','/api/v1/sims/summary/export','Export scoped SIM status as CSV',params=SIM_SUMMARY_FILTERS)
paths['/api/v1/sims/summary/export']['get']['responses']['200']['content']={'text/csv':{'schema':{'type':'string'}}}
operation('get','/api/v1/balance-profiles','List administrator balance profiles',description='Admin only.')
operation('post','/api/v1/balance-profiles','Publish an operator balance profile','BalanceProfileRevision',description='Admin only.')
operation('get','/api/v1/sims/{id}/balances','Read SIM balance metadata and history')
operation('post','/api/v1/sims/{id}/balance-queries','Request a correlated balance query','BalanceQuery')
operation('post','/api/v1/sims/{id}/balance-override','Record a separate manual override','BalanceOverride',description='Admin only.')
operation('get','/api/v1/sims/{id}/activity','Read a SIM activity timeline and effective policy')
operation('get','/api/v1/sim-activity-policies','List scoped scheduled activity policies')
operation('post','/api/v1/sim-activity-policies','Create a disabled activity policy','ActivityPolicyCreate',description='Admin only.')
operation('get','/api/v1/sim-activity-policies/{id}','Read activity policy metadata')
operation('patch','/api/v1/sim-activity-policies/{id}','Update and pause the activity policy','ActivityPolicyUpdate',description='Admin only.')
operation('delete','/api/v1/sim-activity-policies/{id}','Retire the activity policy and preserve its history','ActivityPolicyAction',description='Admin only.')
operation('get','/api/v1/sim-activity-policies/{id}/preview','Preview the scoped SIM coverage')
operation('post','/api/v1/sim-activity-policies/{id}/preview','Preview the expected policy revision','ActivityPolicyAction',description='Admin only.')
for name in ('enable','pause','run'):
    operation('post',f'/api/v1/sim-activity-policies/{{id}}/{name}',f'{name.capitalize()} scheduled activity','ActivityPolicyAction',description='Admin only.')
operation('get','/api/v1/sim-activity-runs','List scoped scheduled activity runs',
          params=({'name':'kind','in':'query','schema':{'type':'string','enum':['sms','call']}},))
operation('get','/api/v1/sim-activity-runs/{id}','Read the activity run and outcome')
operation('post','/api/v1/sim-activity-runs/{id}/cancel','Request cancellation of an owned call',request({}),description='Admin only.')
operation('get','/api/v1/subscription/events','List scoped subscription outbox events',params=[{'name':'after','in':'query','schema':cursor_field}])
operation('get','/api/v1/free-call-destinations','List home and roaming numbers and welcome SMS candidates',read='list',description='Admin only.',
          params=[{'name':key,'in':'query','schema':{'type':'string'}} for key in ('home_plmn','serving_plmn','state')]+
          [{'name':key,'in':'query','schema':cursor_field} for key in ('offset','limit')])
operation('post','/api/v1/free-call-destinations','Add a home or roaming free call number',
          {'oneOf':[{'$ref':'#/components/schemas/'+name} for name in ('HomeFreeCallNumber','RoamingFreeCallNumber')]},
          description='Admin only. A manually added number is approved on creation.')
operation('get','/api/v1/free-call-destinations/{id}','Read free call evidence',description='Admin only. Includes the source welcome SMS when available.')
operation('post','/api/v1/free-call-destinations/{id}/approve','Approve a welcome SMS number',request({}),description='Admin only.')
operation('post','/api/v1/free-call-destinations/{id}/retire','Retire a free call number',request({}),description='Admin only.')

coordinates = {'latitude':{'type':['number','null'],'minimum':-90,'maximum':90},
               'longitude':{'type':['number','null'],'minimum':-180,'maximum':180},
               'location_source':{'type':['string','null'],'maxLength':256}}
for name in ('SiteCreate','SitePatch'):
    schemas[name]['properties'].update(coordinates)
dashboard_root = '/api/v1/dashboards'
dashboard_filters = [{'name':key,'in':'query','schema':{'type':'string'}} for key in (
    'site_id','group_id','device_id','line_id','model','firmware','profile_id','source_id','source',
    'home_plmn','serving_plmn','roaming','rat','status','period','domain','from','to','timezone')]
wallboard_header = {'name':'X-GoIP-Wallboard','in':'header','schema':{'type':'string','maxLength':64},
                    'description':'Optional read-only capability bound to the current portal session.'}
for key, purpose in (('summary','Read a scoped NOC snapshot'),('metrics','Read scoped metric cohorts and time buckets'),
                     ('topology','Read scoped gateway, site, and binding paths'),('incidents','Read scoped incidents and events')):
    operation('get',f'{dashboard_root}/{key}',purpose,params=dashboard_filters+[wallboard_header])
paths[dashboard_root+'/summary']['get']['description'] = (
    'The CS registration count includes fresh authenticated gateway reports with roaming unknown. '
    'The SIM binding count includes the current assignment when the gateway confirms its identity.'
)
operation('get',dashboard_root+'/export','Export the scoped dashboard snapshot as CSV',params=dashboard_filters)
paths[dashboard_root+'/export']['get']['responses']['200']['content']={'text/csv':{'schema':{'type':'string'}}}
operation('get',dashboard_root+'/events','Listen for scoped network snapshot invalidation',params=dashboard_filters)
paths[dashboard_root+'/events']['get']['responses']['200']['content']={'text/event-stream':{'schema':{'type':'string'}}}
operation('get',dashboard_root+'/drilldown','Read a bounded dashboard drilldown',params=dashboard_filters+[
    {'name':key,'in':'query','schema':{'type':'string'}} for key in ('dataset','item','state','limit','offset')])
layout_fields={'name':string(limit=80),'shared':{'type':'boolean'},'settings':{'type':'object'}}
schemas['DashboardLayoutCreate']=request(layout_fields,('name','shared','settings'))
schemas['DashboardLayoutUpdate']=request({**layout_fields,'revision':subscription_revision},('name','shared','settings','revision'))
operation('get',dashboard_root+'/layouts','List built-in, personal, and shared layouts')
operation('post',dashboard_root+'/layouts','Save a dashboard layout','DashboardLayoutCreate')
operation('patch',dashboard_root+'/layouts/{id}','Update a dashboard layout revision','DashboardLayoutUpdate')
operation('delete',dashboard_root+'/layouts/{id}','Delete a dashboard layout revision',request({'revision':subscription_revision},('revision',)))
operation('post',dashboard_root+'/wallboard-sessions','Create an expiring dashboard-only capability',request({
    'filters':{'type':'object'},'seconds':{'type':'integer','minimum':60,'maximum':7200},
    'token':{'type':'string','pattern':'^[0-9a-f]{64}$','writeOnly':True}},('filters','seconds','token')))
operation('post',dashboard_root+'/wallboard-sessions/{id}/revoke','Revoke a wallboard session',request({}))
operation('post',dashboard_root+'/incidents/{id}/actions','Acknowledge or suppress an active incident',request({
    'line_id':string(limit=64),'action':{'type':'string','enum':['acknowledge','suppress']},
    'domain':{'type':'string','enum':['CS','PS','EPS','unspecified']},'reason':string(limit=200),
    'seconds':{'type':'integer','minimum':60,'maximum':86400}},('line_id','action')))

external_filters = [{'name':key,'in':'query','schema':{'type':'string'}} for key in ('cursor','group_id','event_type')]
external_filters.append({'name':'limit','in':'query','schema':{'type':'integer','minimum':1,'maximum':500,'default':50}})
for path, summary in (('events','Read the scoped integration event feed'),('events/stream','Stream scoped integration event pages'),
                      ('inbox/{id}','Read an inbound SMS event'),('messages/{id}/parts','Read SMS part states'),
                      ('messages/{id}/attempts','Read SMS job attempts')):
    parameters = external_filters if path.startswith('events') else []
    if path == 'events/stream':
        parameters = [*parameters,{'name':'Last-Event-ID','in':'header','schema':{'type':'string'}}]
    operation('get','/api/v1/'+path,summary,params=parameters)
paths['/api/v1/events/stream']['get']['responses']['200']['content']={'text/event-stream':{'schema':{'type':'string'}}}

principal_spec = request({'label':string(limit=100),'groups':{'type':'array','maxItems':50,'items':string(limit=64)}},
                         ('label','groups'))
token_spec = request({'scopes':{'type':'array','items':string(limit=64)},'replace_token':string(limit=64),
                      'duration_seconds':{'type':'integer','minimum':1,'maximum':7776000}},('scopes','duration_seconds'))
channel_fields = {'name':string(limit=100),'principal_id':string(limit=64),'group_id':string(limit=64),
                  'provider':{'type':'string','enum':['webhook','telegram','email']},
                  'destination':{'oneOf':[request({'url':string(limit=2000,format='uri')},('url',)),
                                          request({'chat_id':string(limit=20),'thread_id':string(limit=10)},('chat_id',)),
                                          request({'address':string(limit=254,format='email')},('address',))]},
                  'secret_ref':string(limit=128,writeOnly=True),'key_id':string(limit=64),
                  'event_types':{'type':'array','items':string(limit=64)},'enabled':{'type':'boolean','default':False},
                  'inbound_enabled':{'type':'boolean','default':False},'inbound_ref':string(limit=128,writeOnly=True)}
channel_required = ('name','principal_id','group_id','provider','destination','secret_ref','key_id','event_types')
for path, summary in (
    ('integration-principals','List service identities'),('integration-principals/{id}/tokens','List service token metadata'),
    ('integrations','List integration connections'),('integrations/{id}','Read an integration connection'),
    ('integrations/{id}/identities','List linked provider identities'),('integrations/{id}/deliveries','List destination deliveries'),
    ('integration-deliveries','List delivery records'),('integration-deliveries/{id}','Read delivery attempts'),
    ('integration-commands','List your integration command drafts'),('integration-commands/{id}','Preview your command draft'),
):
    operation('get','/api/v1/'+path,summary,description='HTTPS and portal sign-in are required.')
for method, path, summary, spec in (
    ('post','integration-principals','Create a group-scoped service identity',principal_spec),
    ('post','integration-principals/{id}/tokens','Issue or replace an expiring service token',token_spec),
    ('post','integration-tokens/{id}/revoke','Revoke a service token',request({})),
    ('post','integrations','Create an integration connection',request(channel_fields,channel_required)),
    ('patch','integrations/{id}','Update an integration connection',request(
        {**channel_fields,'expected_revision':{'type':'integer','minimum':1}},(*channel_required,'expected_revision'))),
    ('post','integrations/{id}/pair','Issue a one-time provider pairing code',request(
        {'provider_actor':string('Telegram user ID. The configured mailbox supplies the email identity.',limit=19)})),
    ('post','integrations/{id}/test','Queue a synthetic test notification for this destination',request({})),
    ('post','integrations/{id}/revoke-identity','Revoke a provider identity link',request(
        {'provider_actor':string(limit=254)},('provider_actor',))),
    ('post','integration-deliveries/{id}/replay','Replay an inactive delivery',request({})),
    ('post','integration-commands/{id}/confirm','Confirm your previewed SMS reply',request(
        {'confirmation':string(limit=16,writeOnly=True)},('confirmation',))),
):
    operation(method,'/api/v1/'+path,summary,spec,description='HTTPS and portal sign-in are required.')
paths['/api/v1/integration-commands/{id}/confirm']['post']['responses']['202']={'description':'SMS job accepted.'}
for provider, params, body in (
    ('telegram',['X-Telegram-Bot-Api-Secret-Token'],request({'update_id':{'type':'integer'}},('update_id',))),
    ('email',['X-GoIP-Timestamp','X-GoIP-Inbound-Signature'],request({
        'provider_event_id':string(limit=160),'verified_sender':{'const':True},'envelope_from':string(limit=254),
        'raw':string(limit=65536),'reply_ref':string(limit=64)},('provider_event_id','verified_sender','envelope_from','raw'))),
):
    path='/api/v1/inbound/'+provider+'/{id}'
    operation('post',path,'Accept a verified '+provider+' update',body,public=True,description='HTTPS is required.',
              params=[{'name':name,'in':'header','required':True,'schema':{'type':'string'}} for name in params])
    paths[path]['post']['parameters']=[p for p in paths[path]['post']['parameters'] if p['name']!='Idempotency-Key']

bearer_collections=('devices','groups','sites','lines','slots','device-profiles','sim-sources','sims','bindings',
                    'messages','ussd','remotes','configs','jobs')
for collection in bearer_collections:
    op=paths['/api/v1/'+collection]['get']
    op['parameters']=[*op['parameters'],*[
        {'name':name,'in':'query','schema':{'type':'string'}} for name in
        ('cursor','from','to','group_id','site_id','device_id','line_id','sim_id','source_id','profile_id','direction','status','kind')]]
    op['description']+=' For Bearer requests, use a cursor and the filters that apply to this resource.'
    op['responses']['200']['content']['application/json']['schema']={'oneOf':[
        {'$ref':'#/components/schemas/ListResult'},request({'items':{'type':'array','items':{'type':'object'}},
        'cursor':{'type':['string','null']},'has_more':{'type':'boolean'}},('items','cursor','has_more'))]}
bearer_reads={item+suffix for item in bearer_collections for suffix in ('','/{id}')} | {
    'server','jobs/{id}/attempts','network/summary','lines/{id}/network','lines/{id}/network/history',
    'sims/{id}/operator-resolution','sims/{id}/balances','sims/{id}/activity',
    'dashboards/summary','dashboards/metrics','dashboards/topology','dashboards/incidents',
}
bearer_writes={'bindings','messages','ussd','remotes','devices/{id}/actions','bindings/{id}/actions','jobs/{id}/actions'}
bearer_only={'events','events/stream','inbox/{id}','messages/{id}/parts','messages/{id}/attempts'}
for method, supported in (('get',bearer_reads|bearer_only),('post',bearer_writes)):
    for route in supported:
        op=paths['/api/v1/'+route][method]
        op['security']=([{'SessionCookie':[]}] if route not in bearer_only else [])+[{'BearerToken':[]}]
        op['description']+=' Bearer access requires HTTPS, the operation scope, and current group access.'
        op['responses']['429']={'description':'Service identity rate limit reached.'}
        for parameter in op['parameters']:
            if parameter['name']=='X-CSRF-Token':
                parameter.update(required=False,description='Required for cookie authentication.')
schemas['PptpServerUpdate'] = {**request({'enabled': {'type': 'boolean'}}, ['enabled']),
                              'additionalProperties': False}
operation('get', '/api/v1/server/pptp', 'Read native PPTP service and device status',
          description='HTTPS administrator session only. Returns availability, listener state, addresses, device usernames, '
                      'automatic RADMIN enrollment status, startup diagnostics, and managed TCP 1723 and GRE rule status on the VPS. '
                      'SIM settings include per-device base IDs and transports, firmware base ports, and listener ports.')
operation('get', '/api/v1/server/pptp/status', 'Read live PPTP and Remote SIM listener status',
          description='HTTPS administrator session only. Returns starting, running, stopping, failed, offline, disabled, or unknown '
                      'PPTP state, the startup reason, live Remote SIM sockets, firewall state, and current tunnel connections.')
operation('patch', '/api/v1/server/pptp', 'Enable or disable the native PPTP listener', 'PptpServerUpdate',
          description='HTTPS administrator session only. Accounts use each device\'s own RADMIN credential.')
operation('post', '/api/v1/server/pptp/firewall', 'Apply the firewall rules for the running PPTP server',
          description='HTTPS administrator session only. An empty JSON object is required. '
                      'Applies host firewall rules and preserves existing authenticated tunnels.')
operation('post', '/api/v1/server/pptp/peers/{id}', 'Restore automatic PPTP access for a GoIP gateway or SIM Bank',
          description='HTTPS administrator session only. An empty JSON object is required.')
operation('delete', '/api/v1/server/pptp/peers/{id}', 'Revoke the PPTP account for a device',
          description='HTTPS administrator session only. An empty JSON object is required.')
operation('get','/api/v1/server/metrics','Read aggregate runtime measurements',
          description='Requires a portal administrator or an HTTPS service token with ops.metrics.read. Measurements are global.')
paths['/api/v1/server/metrics']['get']['security']=[{'SessionCookie':[]},{'BearerToken':[]}]
paths['/api/v1/server/metrics']['get']['responses']['429']={'description':'Service identity rate limit reached.'}
for name in ('MessageCreate','USSDCreate','BindingCreate','RemoteCreate'):
    schemas[name]['properties']['valid_until']=string('Optional deadline for Bearer requests.',limit=44,format='date-time')
schemas['MessageCreate']['properties'].update(sim_id=refid(),expected_generation={'type':'integer','minimum':1})
for name in ('devices','bindings'):
    paths[f'/api/v1/{name}/{{id}}/actions']['post']['requestBody']['content']['application/json']['schema']['properties'][
        'valid_until']=string('Optional deadline for Bearer requests.',limit=44,format='date-time')


gateway_registration_route = '/api/v1/devices/{id}/registration'
operation('get', '/api/v1/ussd/{id}/transcript', 'Read the USSD request and session transcript',
          description='Operator or administrator access. Read commands, replies, and timestamps for all recorded steps.')
schemas['USSDCreate']['properties']['interactive'] = {
    'type': 'boolean', 'default': False, 'description': 'Keep the portal reply window open on supported firmware.',
}
operation('post', '/api/v1/ussd/{id}/actions', 'Reply to or close the current USSD step',
          request({'action': {'type': 'string', 'enum': ['reply','close']}, 'step_id': {'type': 'integer'},
                   'command': string('The menu response for a reply action.', 182)}, ('action','step_id')))
paths['/api/v1/ussd/{id}/actions']['post']['responses']['202'] = {
    'description': 'Queued the USSD menu action.',
    'content': {'application/json': {'schema': {'$ref': '#/components/schemas/ObjectResult'}}},
}
paths['/api/v1/ussd']['post']['description'] = (
    'A native request requires admitted gateway firmware and current cellular registration for the assigned SIM on the '
    'selected line. Choose interactive mode for operator menu replies.'
)
schemas['DialTest'] = request({
    'line_id': refid(),
    'destination': string(limit=21, pattern=r'^\+?[0-9]{3,20}$'),
    'duration_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 60, 'default': 5},
}, ('line_id', 'destination'))
schemas['DialTest']['additionalProperties'] = False
operation('get', '/api/v1/calls', 'List native dial tests', read='list', params=query,
          description='Group scope applies. An acknowledgment confirms the gateway accepted the request.')
operation('get', '/api/v1/calls/{id}', 'Get a native dial test')
operation('post', '/api/v1/calls', 'Queue a native dial test', 'DialTest',
          description='Requires a confirmed registered SIM and the GoIP-1 dial test profile. The gateway applies the duration.')
paths['/api/v1/calls']['post']['responses']['202'] = {
    'description': 'Queued the dial request',
    'content': {'application/json': {'schema': {'$ref': '#/components/schemas/ObjectResult'}}},
}
paths['/api/v1/messages']['get']['description'] += ' Incoming native reports can include smsc and sender_timestamp.'
paths['/api/v1/messages']['post']['description'] = (
    'Queue SMS submission. Native sending requires an assigned SMS profile. Submission and delivery have separate states.'
)
for path in ('/api/v1/sims', '/api/v1/sims/{id}'):
    paths[path]['get']['description'] += (
        ' assignment_available indicates whether the SIM can be selected for an assignment. '
        'An eligible SIM Bank card can be selected while its slot is offline.'
    )
paths['/api/v1/sims']['get']['description'] += ' The list includes the home network and visible gateway assignment.'
for path in ('/api/v1/sims', '/api/v1/bindings', '/api/v1/lines'):
    for endpoint in (path, path + '/{id}'):
        paths[endpoint]['get']['description'] += (
            ' Visible SIM Bank slots include bank_sim_status, bank_sim_seen_at, bank_card_updated_at, and '
            'bank_card_source. These values come from the same observation as the slots view.'
        )
paths['/api/v1/bindings']['post']['description'] = (
    'Save a SIM assignment. An eligible SIM Bank card can be assigned while its slot is offline. '
    'Card exchange waits for both Remote SIM sessions and a matching card report from the slot session.'
)
paths['/api/v1/bindings']['get']['description'] += ' The list includes gateway confirmation and cellular registration.'
for path in ('/api/v1/bindings', '/api/v1/bindings/{id}'):
    paths[path]['get']['description'] += (
        ' For physical cards, remote_sim_path distinguishes a reset request from a reset response sent to GoIP. '
        'Authorized operators can see bank_iccid, bank_imsi, and bank_card_reported_at from the current slot connection.'
    )
paths['/api/v1/bindings']['get']['parameters'] = [
    *paths['/api/v1/bindings']['get']['parameters'],
    {'name':'active','in':'query','schema':{'type':'string','enum':['1']},
     'description':'Return current assignments. Omit to include released assignments.'},
]
binding_action = paths['/api/v1/bindings/{id}/actions']['post']
binding_action['description'] = (
    'Release requests device reconciliation. Edit and remove apply before adapter dispatch. '
    'Retry can start a new assignment of the same SIM after an interrupted physical SIM or SoftSIM exchange with an unknown outcome. '
    'It keeps the closed assignment and its trace in history. Physical SIM exchange waits for an authenticated slot with a matching card. '
    'The SoftSIM bench test requires an administrator and a compatible GHSFVT Long Command endpoint.'
)
binding_properties = binding_action['requestBody']['content']['application/json']['schema']['properties']
binding_properties['action']['enum'].extend(['discard','retry','replace'])
binding_properties.update(line_id=refid(),sim_id=refid())
binding_action['responses']['200'] = {'description':'Local assignment removed. The previous record remains in history.'}

connection_route = '/api/v1/device-connections'
operation('get', connection_route, 'Read recent device connection events',
          description='Administrator access. Shows the socket address and port and Remote SIM diagnostics. Rejected packets can contain unverified wire IDs.',
          params=tuple({'name': name, 'in': 'query', 'schema': schema} for name, schema in (
              ('device_id', string()), ('service', {'enum': ['radmin', 'sms', 'sim', 'provision']}),
              ('result', {'enum': ['accepted', 'rejected', 'closed', 'pending', 'observed']}),
          )))
paths[connection_route]['get']['responses']['200']['content']['application/json']['schema'] = {
    'type': 'object', 'properties': {'items': {'type': 'array', 'maxItems': 100, 'items': {
        'type': 'object', 'properties': {
            'id': {'type': 'integer'}, 'device_id': {'type': ['string', 'null']},
            'device_name': {'type': ['string', 'null']}, 'service': {'type': 'string'},
            'transport': {'type': 'string'}, 'result': {'type': 'string'}, 'endpoint': {'type': 'integer'},
            'peer_ip': string(format='ipv4'), 'peer_port': {'type': ['integer', 'null']},
            'last_at': string(), 'count': {'type': 'integer', 'minimum': 1},
            'reason': string(), 'wire_id': {'type': ['integer', 'null']},
            'native_role': {'type': ['integer', 'null']}, 'native_command': {'type': ['integer', 'null']},
            'native_payload_bytes': {'type': ['integer','null'], 'minimum':0},
        },
    }}},
}
node_link_legs_route = '/api/v1/node-link-legs'
operation('get', node_link_legs_route, 'Read recent Node Link leg records',
          description=('Administrator access. One record for each leg that this node held as owner end or as card '
                       'device end, newest first. Both ends of a leg share route_id and generation. '
                       'exchange_open means that a card exchange was open when the leg ended: its outcome is unknown. '
                       'A leg left open by an earlier epoch is closed by the restart. reported means that the '
                       'Node Link authority answered the record as it is now, taking or refusing it.'),
          params=tuple({'name': name, 'in': 'query', 'schema': schema} for name, schema in (
              ('role', {'enum': ['owner', 'card']}),
              ('closed_by', {'enum': ['local', 'remote', 'channel', 'restart']}),
              ('route_id', {'type': 'string', 'pattern': '^[0-9]{1,19}$'}),
              ('open', {'enum': ['1', 'true']}),
              ('limit', {'type': 'integer', 'minimum': 1, 'maximum': 100, 'default': 100}),
              ('offset', {'type': 'integer', 'minimum': 0, 'default': 0}),
          )))
nullable_integer = {'type': ['integer', 'null'], 'minimum': 0}
nullable_uuid = {'type': ['string', 'null'], 'format': 'uuid'}
paths[node_link_legs_route]['get']['responses']['200']['content']['application/json']['schema'] = {
    'type': 'object', 'properties': {'items': {'type': 'array', 'maxItems': 100, 'items': {
        'type': 'object', 'properties': {
            'id': {'type': 'integer'}, 'role': {'enum': ['owner', 'card']},
            'epoch': {'type': 'integer', 'minimum': 1}, 'route_id': {'type': 'integer', 'minimum': 1},
            'generation': {'type': 'integer', 'minimum': 1}, 'binding': {'type': ['string', 'null']},
            'peer_node': string(format='uuid'), 'gateway_node': string(format='uuid'),
            'sim_node': string(format='uuid'), 'transit_node': nullable_uuid,
            'gateway_wire_id': {'type': 'integer'}, 'sim_wire_id': {'type': 'integer'},
            'device_id': {'type': ['string', 'null']}, 'device_name': {'type': ['string', 'null']},
            'endpoint': {'type': 'integer'}, 'delivery': {'enum': ['reported', 'unknown', None]},
            'opened_at': string(), 'live_at': {'type': ['string', 'null']}, 'closed_at': {'type': ['string', 'null']},
            'closed_by': {'enum': ['local', 'remote', 'channel', 'restart', None]},
            'close_reason': {'type': ['string', 'null']}, 'bank_lost': {'type': ['boolean', 'null']},
            'exchange_open': {'type': ['boolean', 'null']}, 'observed': string(),
            'path_rtt_us': nullable_integer, 'path_rttvar_us': nullable_integer,
            'path_samples': nullable_integer, 'path_lost': nullable_integer, 'reported': {'type': 'boolean'},
        },
    }},
    'total': {'type': 'integer', 'minimum': 0}, 'limit': {'type': 'integer', 'minimum': 1},
    'offset': {'type': 'integer', 'minimum': 0}},
}
node_link_route = '/api/v1/node-link-routes/{id}'
operation('get', node_link_route, "Join a Node Link route's generations with both ends' leg records",
          description=('Administrator access, at the Node Link authority. The binding with route id `id` and, newest '
                       'first, each generation that the authority issued or that an end reported: the issue record, '
                       "the owner end's and the card device end's reported leg record, and the findings: "
                       'owner_not_reported, card_not_reported (the owner had the OPEN_ACK), open, and outcome_unknown '
                       '(a card exchange was open when the leg ended, or a restart closed it).'),
          params=({'name': 'limit', 'in': 'query', 'schema': {'type': 'integer', 'minimum': 1, 'maximum': 100,
                                                               'default': 100}},))
nullable_time = {'type': ['string', 'null']}
reported_leg = {'type': ['object', 'null'], 'properties': {
    'node': string(format='uuid'), 'epoch': {'type': 'integer', 'minimum': 1}, 'peer_node': string(format='uuid'),
    'delivery': {'enum': ['reported', 'unknown', None]}, 'opened_at': string(), 'live_at': nullable_time,
    'closed_at': nullable_time, 'closed_by': {'enum': ['local', 'remote', 'channel', 'restart', None]},
    'close_reason': {'type': ['string', 'null']}, 'bank_lost': {'type': ['boolean', 'null']},
    'exchange_open': {'type': ['boolean', 'null']}, 'observed': string(), 'reported_at': string(),
    'path': {'type': ['object', 'null'], 'properties': {
        name: {'type': 'integer', 'minimum': 0} for name in ('rtt_us', 'rttvar_us', 'samples', 'lost')}},
}}
paths[node_link_route]['get']['responses']['200']['content']['application/json']['schema'] = {
    'type': 'object', 'properties': {
        'route_id': {'type': 'integer', 'minimum': 1}, 'name': string(), 'gateway_node': string(format='uuid'),
        'sim_node': string(format='uuid'), 'generation': {'type': 'integer', 'minimum': 0},
        'released_at': nullable_time,
        'generations': {'type': 'array', 'maxItems': 100, 'items': {'type': 'object', 'properties': {
            'generation': {'type': 'integer', 'minimum': 1},
            'issued': {'type': ['object', 'null'], 'properties': {
                'gateway_epoch': {'type': 'integer', 'minimum': 1}, 'transit_node': nullable_uuid,
                'issued_at': string(), 'not_after': string(), 'renewals': {'type': 'integer', 'minimum': 0}}},
            'owner': reported_leg, 'card': reported_leg,
            'findings': {'type': 'array', 'items': {
                'enum': ['owner_not_reported', 'card_not_reported', 'open', 'outcome_unknown']}},
        }}},
    }}
node_link_routes = '/api/v1/node-link-routes'
operation('get', node_link_routes, 'List Node Link routes with their newest generation',
          description=('Administrator access, at the Node Link authority. The bindings, unreleased first and then '
                       "newest first, each with both ends' node epoch and last heartbeat, and the join of its newest "
                       'generation as in `GET /api/v1/node-link-routes/{id}`; latest is null before the first.'),
          params=(
              {'name': 'state', 'in': 'query', 'schema': {'enum': ['active', 'released']}},
              {'name': 'limit', 'in': 'query', 'schema': {'type': 'integer', 'minimum': 1, 'maximum': 100,
                                                          'default': 50}},
              {'name': 'offset', 'in': 'query', 'schema': {'type': 'integer', 'minimum': 0, 'default': 0}},
          ))
route_end = {'type': 'object', 'properties': {
    'node': string(format='uuid'), 'wire_id': {'type': 'integer', 'minimum': 1},
    'epoch': {'type': ['integer', 'null'], 'minimum': 1}, 'heartbeat_at': nullable_time}}
paths[node_link_routes]['get']['responses']['200']['content']['application/json']['schema'] = {
    'type': 'object', 'properties': {
        'items': {'type': 'array', 'maxItems': 100, 'items': {'type': 'object', 'properties': {
            'route_id': {'type': 'integer', 'minimum': 1}, 'name': string(), 'gateway': route_end, 'sim': route_end,
            'transit_node': nullable_uuid, 'generation': {'type': 'integer', 'minimum': 0},
            'released_at': nullable_time, 'created_at': string(),
            'latest': {'type': ['object', 'null'], 'properties': paths[node_link_route]['get']['responses']['200'][
                'content']['application/json']['schema']['properties']['generations']['items']['properties']},
        }}},
        'total': {'type': 'integer', 'minimum': 0}, 'limit': {'type': 'integer', 'minimum': 1},
        'offset': {'type': 'integer', 'minimum': 0},
    }}
radmin_devices_route = '/api/v1/radmin-devices'
operation('get', radmin_devices_route, 'List devices with enrolled RADMIN credentials', read='list',
          description='Return one row for each device in the account scope. A current session ID belongs to the signed-in session.',
          params=(
              {'name':'q', 'in':'query', 'schema':string(limit=200)},
              {'name':'limit', 'in':'query', 'schema':{'type':'integer','minimum':1,'maximum':500,'default':50}},
              {'name':'offset', 'in':'query', 'schema':{'type':'integer','minimum':0,'default':0}},
          ))
radmin_device_properties = {
    'id': string(), 'name': string(), 'kind': {'enum':['gateway','simbank']}, 'wire_id': string(limit=128),
    'status': {'enum':['waiting_registration','online','offline','disabled']},
    'peer_ip': {'type':['string','null'],'format':'ipv4'}, 'last_seen': {'type':['string','null']},
    'session_id': {'type':['string','null']},
}
paths[radmin_devices_route]['get']['responses']['200']['content']['application/json']['schema'] = {
    'allOf': [{'$ref':'#/components/schemas/ListResult'}, {'type':'object','properties': {'items': {
        'type':'array','items':{'type':'object', 'properties':radmin_device_properties,
                               'required':list(radmin_device_properties)},
    }}}],
}
sim_transports = ['udp', 'tcp', 'udp_rc4', 'tcp_rc4']
sim_formats = ['long', 'short', '']
gateway_transport = {'protocol': {'type': 'string', 'enum': ['sms', 'radmin']},
                     'line': {'type': 'integer', 'minimum': 0, 'maximum': 256,
                              'description': 'Physical line for SMS. Use 0 for RADMIN.'}}
operation('get', gateway_registration_route, 'Read device registration metadata',
          description='Administrator access. The response omits credentials.')
registration_time = {'type': ['string', 'null'], 'description': 'Last accepted registration, if available.'}
source_restriction = {'type': ['string', 'null'], 'format': 'ipv4',
                      'description': 'A fixed source IPv4 address. Null means no restriction for this device.'}
source_field = {'anyOf': [string(format='ipv4'), {'type': 'string', 'const': ''}, {'type': 'null'}],
                'description': 'Omit the field, use null, or leave it empty for a device with a changing IPv4 address.'}
registration_metadata = {
    'type': 'object',
    'properties': {
        'kind': {'type': 'string', 'enum': ['gateway', 'simbank']},
        'credential_store_ready': {'type': 'boolean'},
        'items': {'type': 'array', 'items': {'type': 'object', 'properties': {
            **gateway_transport, 'wire_id': string(limit=128), 'source_ip': source_restriction,
            'last_seen': registration_time,
        }}},
        'sim': {'type': 'array', 'items': {'type': 'object', 'properties': {
            'ordinal': {'type': 'integer', 'description': 'Physical line or slot number.'},
            'role': {'type': 'integer', 'enum': [1, 2], 'description': '1 for a bank slot. 2 for a gateway line.'},
            'base_id': {'type': 'integer'}, 'wire_id': {'type': 'integer'}, 'source_ip': source_restriction,
            'transport': {'type': 'string', 'enum': sim_transports},
            'data_format': {'type': 'string', 'enum': sim_formats},
            'last_seen': registration_time, 'last_command': {'type': ['integer', 'null'], 'enum': [1, 3, 101, None]},
        }}},
    },
}
paths[gateway_registration_route]['get']['responses']['200']['content']['application/json']['schema'] = registration_metadata
gateway_credentials = request({
    **gateway_transport, 'wire_id': string(limit=128), 'source_ip': source_field,
    'secret': string('Leave empty to keep the saved password.', limit=128, writeOnly=True, minLength=0),
}, ('protocol', 'line', 'wire_id', 'secret'))
remote_sim_credentials = request({
    'protocol': {'type': 'string', 'const': 'sim'}, 'line': {'type': 'integer', 'const': 0},
    'base_id': {'type': 'integer', 'minimum': 1, 'maximum': 42949672},
    'source_ip': source_field,
    'transport': {'type': 'string', 'enum': sim_transports,
                  'description': 'Omit to keep the saved transport. New endpoints use TCP, or TCP with RC4 if you supply a key.'},
    'secret': string('Leave empty to keep the saved password.', limit=63, writeOnly=True, minLength=0),
    'encryption_key': string(limit=128, writeOnly=True, minLength=0),
    'data_format': {'type': 'string', 'enum': sim_formats, 'minLength': 0,
                    'description': 'The default is Long for a gateway and empty for a SIMbank. Omit to keep the saved format.'},
}, ('protocol', 'line', 'base_id', 'secret'))
operation('post', gateway_registration_route, 'Configure device registration',
          {'oneOf': [gateway_credentials, remote_sim_credentials]},
          description='Administrator access over HTTPS. Remote SIM provisions all lines or slots of the device.')
revocation_transport = {
    'protocol': {'type': 'string', 'enum': ['sms', 'radmin', 'sim']},
    'line': {**gateway_transport['line'], 'description': 'Physical line for SMS. Use 0 for RADMIN or Remote SIM.'},
}
reveal_route = '/api/v1/devices/{id}/registration/reveal'
operation('post', reveal_route, 'Show one saved device credential',
          request({**revocation_transport, 'field': {'type': 'string', 'enum': ['password', 'encryption_key']}},
                  ('protocol', 'line', 'field')),
          description='Administrator access over HTTPS. The response must not be cached. Access is audited.')
reveal_operation = paths[reveal_route]['post']
reveal_operation['parameters'] = [p for p in reveal_operation['parameters'] if p['name'] != 'Idempotency-Key']
reveal_operation['responses']['200']['content']['application/json']['schema'] = {
    'type': 'object', 'properties': {'value': {'type': 'string'}}, 'required': ['value'],
}
device_action = paths['/api/v1/devices/{id}/actions']['post']
device_action['requestBody']['content']['application/json']['schema']['properties']['action']['enum'].append('delete')
device_action['description'] += ' Only an administrator can delete a device. Deletion removes its registrations and unused lines or slots.'
operation('delete', gateway_registration_route, 'Revoke device registration credentials',
          request(revocation_transport, ('protocol', 'line')), description='Administrator access over HTTPS.')

setup_route = '/api/v1/devices/{id}/setup'
setup_secret = string('Leave empty to keep the saved credential.', 128, minLength=0, writeOnly=True)
setup_legacy = {'wire_id': string(limit=128), 'secret': setup_secret}
for resource, properties in (
    ('devices', {'reported_serial': string(limit=64), 'reported_model': string(limit=96),
                 'reported_firmware': string(limit=96), 'hardware_reported_at': string(format='date-time')}),
    ('lines', {'reported_imei': string('Reported modem IMEI. Administrator and operator only.',
                                      limit=15, pattern='^[0-9]{15}$'),
               'imei_report_source': {'type': 'string', 'enum': ['sms', 'sim']},
               'dial_ready': {'type': 'boolean', 'description': 'The assigned SIM is registered and the gateway has the dial test profile.'},
               'ussd_menu_supported': {'type': 'boolean', 'description': 'The admitted gateway firmware supports operator USSD replies.'},
               'imei_reported_at': string(format='date-time')}),
):
    item_schema = {'type': 'object', 'properties': properties}
    path = '/api/v1/' + resource
    paths[path + '/{id}']['get']['responses']['200']['content']['application/json']['schema'] = item_schema
    paths[path]['get']['responses']['200']['content']['application/json']['schema'] = {
        'allOf': [{'$ref': '#/components/schemas/ListResult'},
                  {'properties': {'items': {'type': 'array', 'items': item_schema}}}],
    }
setup_sim = {name: field for name, field in remote_sim_credentials['properties'].items()
             if name not in ('protocol', 'line', 'source_ip')}
setup_sim['secret'] = {**setup_secret, 'maxLength': 63}
firmware_profile = {'type': 'string', 'enum': ['goip1-ghsfvt', 'goip-gst', 'goip-gs', 'smbt32']}
refresh_interval = {'type': 'integer', 'minimum': 0, 'maximum': 86400}
setup_fields = {
    'server_ip': {'type': ['string', 'null'], 'format': 'ipv4',
                  'deprecated': True, 'description': 'Deprecated input. The platform selects its provision address.'},
    'source_ip': source_field,
    'serial': string('The serial number is the device PPTP username. Omit or leave empty to keep the saved serial.', limit=64),
    'radmin': {'anyOf': [request(setup_legacy, tuple(setup_legacy)), {'type': 'null'}]},
    'sms': {'type': ['array', 'null'], 'items': request({
        'wire_id': string(limit=64), 'secret': {**setup_secret, 'maxLength': 64},
        'line': {**gateway_transport['line'], 'minimum': 1, 'description': 'Physical SMS line number.'},
    }, ('wire_id', 'secret', 'line'))},
    'sim': {'anyOf': [request(setup_sim, ('base_id', 'secret')), {'type': 'null'}]},
    'provision': {'anyOf': [request({'profile': firmware_profile, 'refresh_seconds': refresh_interval,
                                   'serial': string('Omit or leave empty to keep the saved serial. If there is no saved serial, the first authorized download supplies it.', limit=64)},
                                   ('profile', 'refresh_seconds')), {'type': 'null'}]},
}
schemas['DeviceSetup'] = request(setup_fields, ('radmin', 'sms', 'sim', 'provision'))
schemas['DeviceCreate']['properties']['setup'] = {'$ref': '#/components/schemas/DeviceSetup'}
operation('get', setup_route, 'Read device setup', description='Administrator access over HTTPS. Treat the Provision Server URL as a credential.')
paths[setup_route]['get']['responses']['200']['content']['application/json']['schema'] = {
    'type': 'object', 'properties': {**registration_metadata['properties'],
        'capacity': {'type': 'integer'}, 'serial': string(), 'server_address': {'type': ['string', 'null'], 'format': 'ipv4'},
        'setup': {'type': ['object', 'null'], 'properties': {
            **{name: {'type': 'boolean'} for name in ('radmin', 'sms', 'sim')},
            'server_ip': setup_fields['server_ip'], 'source_ip': source_restriction,
            'profile': {**firmware_profile, 'type': ['string', 'null'], 'enum': firmware_profile['enum'] + [None]},
            'refresh_seconds': refresh_interval, 'last_download': registration_time,
            'provision_url': {'type': ['string', 'null'], 'format': 'uri'},
        }},
    },
}
operation('post', setup_route, 'Save device setup', 'DeviceSetup',
          description='Administrator access over HTTPS. Updates the selected services atomically. Use null to omit a service or stop Auto-provision.')


operation('get', '/api/v1/sims/{id}/atr', 'Read SIM ATR',
          description='Returns the last validated hardware ATR for the identified SIM or the SoftSIM template ATR.')
paths['/api/v1/sims/{id}/atr']['get']['responses']['200']['content']['application/json']['schema'] = request({
    'atr': {'type': ['string', 'null'], 'maxLength': 66},
    'source': {'enum': ['sim_bank', 'pcsc', 'softsim', None]},
    'observed_at': {'type': ['string', 'null'], 'format': 'date-time'},
}, ('atr', 'source', 'observed_at'))
operation('get', '/api/v1/lines/{id}/apdu', 'Read recent GoIP card exchanges',
          params=[{'name': 'sim_id', 'in': 'query', 'schema': {'type': 'string'},
                   'description': 'Return conflict if this SIM is no longer assigned to the line.'}],
          description='Operator access to the line and the SIM in the exchange is required. The route stores at most 24 entries. '
                      'Entries can contain APDU headers and status words. The optional wire_hex field contains '
                      'complete ATR, PPS, procedure bytes, and supported file selection exchanges. '
                      'If the current assignment has no entries, the response can show the previous assignment for the same SIM and line. '
                      'If the line has no assignment, the response can show the latest released exchange that the operator can access.')
apdu_fields = {
    'at': {'type': 'string', 'format': 'date-time'},
    'direction': {'enum': ['to_card', 'from_card']},
    'kind': {'enum': ['reset', 'atr', 'pps', 'command', 'status', 'procedure', 'fragment', 'repeat']},
    'bytes': {'type': 'integer', 'minimum': 0},
    'code': {'type': ['string', 'null'], 'maxLength': 14},
}
paths['/api/v1/lines/{id}/apdu']['get']['responses']['200']['content']['application/json']['schema'] = request({
    'connected': {'type': 'boolean'},
    'previous_assignment': {'const': True, 'description': 'The entries belong to an earlier assignment.'},
    'items': {'type': 'array', 'maxItems': 24, 'items': request({
        **apdu_fields, 'wire_hex': {'type': 'string', 'maxLength': 776},
    }, apdu_fields)},
}, ('connected', 'items'))


def contract(*, postgres=False):
    document = deepcopy(BASELINE)
    if postgres:
        document['info'].update(version='0.4.0', description='FastAPI portal and integration API with PostgreSQL group scopes.')
        document['components']['securitySchemes']['BearerToken']={'type':'http','scheme':'bearer'}
        document['paths'] = deepcopy(paths)
        document['components']['schemas'] = deepcopy(schemas)
        document['paths']['/ready'] = {
            'get': {
                'summary': 'PostgreSQL readiness',
                'security': [],
                'responses': {
                    '200': {'description': 'The database is reachable and migrations are current'},
                    '503': {'description': 'The database or its schema is unavailable'},
                },
            },
        }
    return document
