"""Prepare the pinned 15.6.2 static UI in the temporary build tree.

Compile trusted source literals only. DOM attributes never become executable code.
"""
import html
import json
import re
import sys
from pathlib import Path


def convert(root):
    styles = {}
    handlers = []
    dynamic = {}
    def css(s):
        return str(styles.setdefault(s.strip(), len(styles)))

    def event(kind, body, quoted):
        args = []
        def var(m):
            args.append(m[1])
            return 'argv[' + str(len(args)-1) + ']'
        if quoted:
            body = re.sub(r'" \+ (.*?) \+ "', var, body)
            # Preserve string context in selectors and typed numeric arguments in calls.
            body = re.sub(r'argv\[\d+\]',lambda m: "' + "+m[0]+" + '" if body[:m.start()].count("'")%2 else m[0],body)
        else:
            body = html.unescape(body)
        key = str(len(handlers))
        handlers.append('function(event,argv){'+body+'}')
        q = r'\"' if quoted else '"'
        data = key
        if args:
            data += ':" + encodeURIComponent(JSON.stringify(['+', '.join(args)+'])) + "'
        return ' data-ui-'+kind.lower()+'='+q+data+q

    def layout(m):
        value = m[1]
        if '" + ' not in value:
            key = css(value)
        elif 'trbgcolor' in value:
            key = '" + uiRowColors[trbgcolor] + "'
        else:
            cond = re.fullmatch(r'(.*?)" \+ \(([^?]+) \? "(.*?)" : "(.*?)"\) \+ "',value)
            if not cond:
                raise ValueError(value)
            key = '" + ('+cond[2]+' ? "'+css(cond[1]+cond[3])+'" : "'+css(cond[1]+cond[4])+'") + "'
        return r' data-layout=\"'+key+r'\"'

    index = root/'index.html'
    text = re.sub(r' (on\w+)="([^"]*)"', lambda m:event(m[1][2:],m[2],False),index.read_text(),flags=re.I)
    text = re.sub(r' style="([^"]*)"',lambda m:' data-layout="'+css(m[1])+'"',text)
    index.write_text(text)
    for file in sorted((root/'js').glob('*.js')):
        if file.name.endswith('.min.js'):
            continue
        text = file.read_text()
        for color in re.findall(r'trbgcolor = "(rgba[^"]+)";',text):
            dynamic[color]=css('background-color: '+color+';')
        text = re.sub(r' (on\w+)=\\"(.*?)\\"',lambda m:event(m[1][2:],m[2],True),text,flags=re.I)
        text = re.sub(r' style=\\"(.*?)\\"',layout,text)
        text = re.sub(r'\.attr\("onclick", "(.*?)"\);\s*$',lambda m:'.prop("onclick",function(event){'+m[1].replace('" + index + "', 'index')+'});\n',text,flags=re.M)
        text = re.sub(r" style='([^']+)'",lambda m:" data-layout='"+css(m[1])+"'",text)
        if re.search(r" (on(?:click|submit|change)|style)=",text,re.I):
            raise ValueError("Unconverted inline content in "+file.name)
        file.write_text(text)
    with (root/'css/main.css').open('a') as f:
        for value,key in styles.items():
            f.write('\n[data-layout="'+str(key)+'"][data-layout]{'+value+'}\n')
    if handlers:
        with (root/'js/common.js').open('a') as f:
            f.write('\nconst uiRowColors='+json.dumps(dynamic)+';\n')
            f.write('(()=>{const handlers=[\n'+',\n'.join(handlers)+'];\n')
            f.write("""
function bind(el){
  for(const type of ['click','change','submit']){
    const value=el.getAttribute('data-ui-'+type);
    if(value===null) continue;
    const [key,params]=value.split(':');
    if(!/^[0-9]+$/.test(key) || !handlers[Number(key)]) continue;
    const fn=handlers[Number(key)];
    const args=params ? JSON.parse(decodeURIComponent(params)) : [];
    el['on'+type]=function(event){return fn.call(this,event,args)};
    el.removeAttribute('data-ui-'+type);
  }
}
function attach(node){
  if(node.nodeType!==1)return;
  bind(node);
  node.querySelectorAll('[data-ui-click],[data-ui-change],[data-ui-submit]').forEach(bind);
}
new MutationObserver(changes=>{
  for(const change of changes) change.addedNodes.forEach(attach);
}).observe(document.documentElement,{childList:true,subtree:true});
attach(document.documentElement);
})();
""")
    print(root.name, len(handlers),'event handlers and',len(styles),'style rules')


if __name__=='__main__':
    for name in ('www','dohwww'):
        convert(Path(sys.argv[1])/name)
