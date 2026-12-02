import json
import re
from html import escape
from utils.CustomPage.CustomPageBuilder import CustomPageBuilder
from utils.Config import Config
import constants as _C

# TA.py builds the Findings cell as "<status badge> <name> <i>(Source: <source>)</i>".
# The badge is ours; name and source come from the Trusted Advisor API.
_FINDING_CELL = re.compile(r"^(<span class='badge badge-\w+'>\w+</span>) (.*) <i>\(Source: (.*)\)</i>$", re.DOTALL)


def _escapeCell(value):
    """Escape one TA table cell, keeping only the status badge TA.py adds."""
    s = str(value)
    m = _FINDING_CELL.match(s)
    if m:
        return "{} {} <i>(Source: {})</i>".format(m.group(1), escape(m.group(2)), escape(m.group(3)))
    return escape(s)


class TAPageBuilder(CustomPageBuilder):
    hasError = False
    def customPageInit(self):
        if not self.data.taError == '':
            self.hasError = True
            
        return

    def buildContentSummary_customPage(self):
        if self.hasError:
            return ["<span>{}</span>".format(escape(str(self.data.taError)))]
        # info = self.data.taFindings

        pass

    def buildContentDetail_customPage(self):
        if self.hasError:
            return

        output = []
        
        for pillar, pillarInfo in self.data.taFindings.items():
            rows = pillarInfo[0]
            head = pillarInfo[1]
            summ = pillarInfo[2]

            op = self.formatOutput(pillar, head, rows)

            cardTitle = "{} <span class='badge badge-danger'>{} Error</span> <span class='badge badge-warning'>{} Warning</span> <span class='badge badge-success'>{} Ok</span>".format(escape(str(pillar)), escape(str(summ['Error'])), escape(str(summ['Warning'])), escape(str(summ['OK'])))

            card = self.generateCard(pid=self.getHtmlId(pillar), html=op, cardClass='primary', title=cardTitle, titleBadge='', collapse=True, noPadding=False)
            items = [[card, '']]
        
            output.append(self.generateRowWithCol(12, items, "data-context='settingTable'"))

        return output

    def formatOutput(self, title, thead, rowInfo):
        htmlO = []
        htmlO.append("<table class='table table-bordered table-hover'>")
        
        fieldSize = len(thead)
        for headInfo in thead:
            htmlO.append(f"<th>{escape(str(headInfo))}</th>")

        for row in rowInfo:
            # print(row)
            htmlO.append("<tr data-widget='expandable-table' aria-expanded='false'>")
            for i in range(fieldSize):
                htmlO.append(f"<td>{_escapeCell(row[i])}</td>")
            htmlO.append("</tr>")
            htmlO.append("<tr class='expandable-body d-none'><td colspan={}><p style='display: none;'>{}</p></td></tr>".format(fieldSize, escape(str(row[fieldSize]))))

        htmlO.append("</table>")
        return ''.join(htmlO)
