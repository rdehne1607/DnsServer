"""Exercise native provisioning in an isolated disposable loopback-only DNS container."""
import os, secrets, subprocess as sp, sys, time, uuid, requests

def docker(*args):
    return sp.check_output(['docker',*args],text=True).strip()

subject=str(uuid.uuid4())
group=str(uuid.uuid4())
token=secrets.token_urlsafe(48)
password=secrets.token_urlsafe(36)
os.environ.update(TECHNITIUM_SCIM_TOKEN=token,TECHNITIUM_SCIM_GROUP=group,DNS_SERVER_ADMIN_PASSWORD=password)
cid=docker('run','-d','-p','127.0.0.1::5380','-p','127.0.0.1::8789','-e','TECHNITIUM_SCIM_GROUP',
           '-e','TECHNITIUM_SCIM_TOKEN','-e','DNS_SERVER_ADMIN_PASSWORD','-e','DNS_SERVER_DOMAIN=dns.example.org',
           '-e','DNS_SERVER_WEB_SERVICE_LOCAL_ADDRESSES=0.0.0.0',sys.argv[1])
s=requests.Session()
s.trust_env=False
def port(n):return 'http://'+docker('port',cid,str(n)+'/tcp').splitlines()[0]
def wait():
    global ui,url,auth
    auth={}
    for i in range(60):
        try:
            ui=port(5380)
            url=port(8789)+'/scim/v2/'
            if s.get(url+'Users',timeout=2).status_code==401:break
        except requests.RequestException:pass
        time.sleep(1)
    else:raise RuntimeError('SCIM listener not ready')
    assert s.get(ui+'/scim/v2/Users',timeout=3).status_code==404
    auth={'Authorization':'Bearer '+api('user/login',user='admin',**{'pass':password})['token']}

def api(path,**body):
    res=s.post(ui+'/api/'+path,data=body,headers=auth,timeout=6).json()
    assert res['status']=='ok',path
    return res.get('response',res)

def request(path,method='GET',body=None,code=200,**params):
    res=s.request(method,url+path,params=params,json=body,headers={'Authorization':'Bearer '+token,
        'Content-Type':'application/scim+json'},timeout=5)
    assert res.status_code==code,(method,path,res.status_code)
    return res.json() if res.content else None

def patch(path,op,key,value=None,code=200):
    return request(path,'PATCH',{'Operations':[dict(op=op,path=key,value=value)]},code)

try:
    wait()
    page=s.get(ui+'/',timeout=5)
    policy=page.headers['Content-Security-Policy']
    assert 'unsafe-' not in policy and "form-action 'self'" in policy
    assert 'data-ui-click=' in page.text and ' onclick=' not in page.text
    assert 'new MutationObserver' in s.get(ui+'/js/common.js',timeout=5).text
    request('ServiceProviderConfig')
    endpoint=port(8789)+'/oidc/backchannel-logout'
    assert s.get(endpoint,timeout=4).status_code==400
    assert s.post(endpoint,data={'logout_token':'invalid'},timeout=4).status_code==400
    assert s.post(ui+'/oidc/backchannel-logout',data={'logout_token':'invalid'},timeout=4).status_code==404
    assert api('user/session/get')['username']=='admin'
    assert request('Users')['totalResults']==0
    assert request('Groups',filter='externalId eq "'+group+'"')['Resources'][0]['id']==group
    request('Users','POST',dict(userName='admin',externalId=subject),409)
    request('Users','POST',dict(userName='fixture',externalId=subject,active=True),201)
    user='Users/'+subject
    grp='Groups/'+group
    patch(user,'add','externalId',str(uuid.uuid4()),409)
    patch(grp,'add','members',[dict(value=subject)])
    assert 'Administrators' in api('admin/users/get',user='fixture')['memberOfGroups']
    assert request('Users',filter='userName eq "fixture"')['Resources'][0]['id']==subject
    key=api('admin/sessions/createToken',user='fixture',tokenName='test')['token']
    def allowed():
        return s.post(ui+'/api/admin/users/list',headers={'Authorization':'Bearer '+key},timeout=4).json()['status']=='ok'
    assert allowed()
    patch(grp,'remove','members[value eq "'+subject+'"]')
    assert not allowed()
    assert 'Administrators' not in api('admin/users/get',user='fixture')['memberOfGroups']
    patch(grp,'add','members',[dict(value=subject)])
    assert not allowed()
    patch(user,'replace','active',False)
    assert api('admin/users/get',user='fixture')['disabled']
    assert not request(grp)['members']
    patch(user,'replace','active',True)
    request(grp,'PUT',dict(displayName='technitium-admins',externalId=group,members=[dict(value=subject)]))
    docker('restart',cid)
    wait()
    assert request(grp)['members']==[dict(value=subject)]
    request(user,'DELETE',code=204)
    assert not request('Users')['totalResults']
    assert 'Administrators' in api('admin/users/get',user='admin')['memberOfGroups']
    print('PASS native SCIM, pinning, token revocation, persistence, listener isolation and local admin protection')
finally:
    docker('rm','-f',cid)
