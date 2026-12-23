from html import escape, unescape
import os
import json
import re

from utils.Config import Config
from services.PageBuilder import escapeFindingValue
import constants as _C

# The <a> that utils.Tools.htmlLink writes: href is the last attribute, single-quoted.
_LINK_RE = re.compile(r"<a\b[^>]*\bhref='([^']*)'[^>]*>(.*?)</a>", re.S)
_WEB_URL_RE = re.compile(r'^https?://[^\s<>"\']+$', re.I)
# A section key that is only unique inside its category.
_LOCAL_ID_RE = re.compile(r'^(BP)?\d+$')

class Framework():
    def __init__(self, data):
        self.stats = []
        self.controls = []
        self.data = data
        self.framework = type(self).__name__
        pass
    
    def gateCheck(self):
        return True
    
    def getFilePath(self):
        filepath = _C.FRAMEWORK_DIR + '/' + self.framework + '/map.json'
        exists = os.path.exists(filepath)
        if not exists:
            return False
            
        return filepath
        
    def readFile(self):
        p = self.getFilePath()
        if p == False:
            print(p + " not exists, skip framework generation")
            return False
        
        self.map = json.loads(open(p).read())
    
    def getMetaData(self):
        self._hookGenerateMetaData()
        return self.map['metadata']
    
    # To be overwrite if needed
    def _hookGenerateMetaData(self):
        pass

    def _hookPostItemActivity(self, title, section, checks, comp):
        return title, section, checks, comp

    def _hookPostItemsLoop(self):
        pass

    # Extra keys for framework_<NAME> in api-full.json (PBMY adds 'kpi').
    # Called after generateMappingInformation(), so self.controls is set.
    def apiExtras(self):
        return {}
    
    # ['Main', 'ARC-003', 0, '[iam,rootMfaActive] Root ID, Admin<br>[iam.passwordPolicy] sss', 'Link 1<br>Link2']
    def generateMappingInformation(self):
        ## Not Available, Comply, Not Comply
        summ = {}
        outp = []
        
        emptyCheckDefaultMsg = ""
        if 'emptyCheckDefaultMsg' in self.map['metadata']:
            emptyCheckDefaultMsg = self.map['metadata']['emptyCheckDefaultMsg']
        
        controls = []
        for title, sections in self.map['mapping'].items():
            # outp.append(self.formatTitle(title))
            # [Manual, Compliant, Not Comply]
            if not title in summ:
                summ[title] = [0,0,0]
                
            comp = 1
            for section, maps in sections.items():
                arr = []
                checks = links = ''
                pre = []
                if len(maps) == 0:
                    # outp.append("Framework does not has relevant check, manual intervention required")
                    comp = 0
                    checks = emptyCheckDefaultMsg
                
                else: 
                    for _m in maps:
                        tmp = self.getContent(_m)
                        pre.append(tmp)
                        
                    checks, links, comp = self.formatCheckAndLinks(pre)

                rawTitle, rawSection = title, section
                title, section, checks, comp = self._hookPostItemActivity(title, section, checks, comp)
                
                outp.append([title, section, comp, checks, links])
                controls.append(self.buildControl(rawTitle, rawSection, comp, maps, pre))
                pos = comp
                if(comp==-1):
                    pos = 2
                
                summ[title][pos] += 1    
        
        self._hookPostItemsLoop()
        self.stats = summ
        self.controls = controls
        return outp

    # Structured view of one control, the api-full.json form of the HTML row
    # the AdminLTE page shows (docs/dev-agents.md, "framework_<NAME>.controls").
    def buildControl(self, category, section, comp, maps, packedData):
        cid, title = self.splitControlId(category, section)
        checks = []
        refs = []
        seen = set()
        for _m, v in zip(maps, packedData):
            if not _m or not v:
                continue
            serv, check = _m.split(".")
            checks.append({"service": serv, "check": check, "status": self.checkStatus(v, serv, check)})
            for url, text in _LINK_RE.findall(v.get('l') or ''):
                url = unescape(url).strip()
                # Only web links: the UI renders these as <a href>, so no javascript: or relative paths.
                if url in seen or not _WEB_URL_RE.match(url):
                    continue
                seen.add(url)
                # Decode first, then strip tags, so no markup survives in the title.
                refs.append({"title": re.sub(r'<[^>]*>', '', unescape(text)).strip() or url, "url": url})

        return {
            "id": cid,
            "title": self.controlTitle(category, section, title),
            "category": category,
            "section": section,
            "status": comp,
            "checks": checks,
            "references": refs
        }

    @staticmethod
    def splitControlId(category, section):
        """(id, title from the map key). Keys are 'CloudTrail.' + '1', 'SEC01' + 'BP01',
        'CC1.1 - Title' (SOC2) or 'FND01-BP01 Title' (WAFS2027)."""
        sid, sep, title = section.partition(' - ')
        if not sep:
            sid, _, title = section.partition(' ')
        sid, title = sid.strip(), title.strip()
        if category.endswith('.'):
            return category + sid, title
        if _LOCAL_ID_RE.match(sid):
            # 'SEC01' + 'BP01' -> 'SEC01-BP01'; RMiT '10.18' + '1' -> '10.18-1'
            return category + '-' + sid, title
        return sid, title

    # Title from the map key, else from the map's optional top-level 'titles'
    # (section key -> title, IRDAI). WAFS overrides it with the WA Tool lens.
    def controlTitle(self, category, section, mapTitle):
        return mapTitle or self.map.get('titles', {}).get(section, '')

    # 'fail' | 'pass' | 'notRun' for the base logic: a check of a scanned service that is
    # not in the failure summary counts as passed; a service not in the scan is notRun.
    # (The AdminLTE page still shows both as passed.)
    def checkStatus(self, packed, serv, check):
        if 'r' in packed:
            return 'fail'
        if check != '$length' and serv not in self.data:
            return 'notRun'
        return 'pass'
    
    def generateGraphInformation(self):
        outp = {}
        _m = 0  # manual
        _c = 0  # compliant
        _n = 0  # not comply
        for _sect, _counter in self.stats.items():
            _m += _counter[0]
            _c += _counter[1]
            _n += _counter[2]
            
        outp['mcn'] = [_m, _c, _n]
        outp['stats'] = self.stats
        return outp
    
    ## <TODO>
    def formatTitle(self, title):
        return '<h3>' + title + '</h3>'
        
    def getContent(self, _m):
        if len(_m) == 0:
            return
        
        serv, check = _m.split(".")
        if check == '$length':
            cnt = self.getResourceCount(serv)
            if cnt == 0:
                return {"c": serv, "d": "Need at least 1 "+serv, "r": {}, "l": ''}
            else:
                return {"c": "Has {} actives {}".format(cnt, serv), "d": "Has #cnt "+serv}
        
        if serv in self.data and check in self.data[serv]['summary']:
            tmp = self.data[serv]['summary'][check]
            
            ## <TODO>
            # format affectedResources to have better HTML output
            ln = tmp.get('__links', '')
            if ln == '':
                print('###########:', check)

            return {"c": check, "d": tmp['shortDesc'], "r": tmp['__affectedResources'], "l": "<br>".join(ln)}
        else:
            return {"c": check}
            
    def getResourceCount(self, serv):
        d = Config.get('cli_services', {})
        if serv in d:
            return d[serv]
        else:
            return 0
            
    def formatCheckAndLinks(self, packedData):
        links = []
        comp = 1
        
        checks = ["<dl>"]
        for v in packedData:
            if "r" in v:
                tmp = ['<ul>']
                for _reg, _affected in v['r'].items():
                    # escapeFindingValue: a bare <b> (the IAM root user) stays bold, not text.
                    tmp.append("<li><b>[" + escape(str(_reg)) + "]</b>" + ", ".join(escapeFindingValue(r) for r in _affected) + "</li>")
                
                tmp.append("</ul>")
                    
                c = "<dt class='text-danger'><i class='fas fa-times'></i> [{}] - {}</dt>{}</dd>".format(v['c'], v['d'], "".join(tmp))
                links.append(v['l'])
                comp = -1
            else:
                c = "<dt class='text-success'><i class='fas fa-check'></i> [{}]</i></dt>".format(v['c'])
                
            checks.append(c)
        checks.append("</dl>")
        
        return ["".join(checks), "<br>".join(links), comp]
    
    def _hookPostBuildContentDetail(self):
        pass