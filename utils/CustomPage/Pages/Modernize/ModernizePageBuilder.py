from utils.CustomPage.CustomPageBuilder import CustomPageBuilder


class ModernizePageBuilder(CustomPageBuilder):
    """AdminLTE Modernize page: a pointer to the Cloudscape page.

    The pathways (tracks, Sankey and tables) are only drawn in the Cloudscape
    report, from api-full.json. This page loads no external script.
    """

    def buildContentSummary_customPage(self):
        html = ("Modernization pathways are shown in the Cloudscape report: open "
                "<a href='index.html#/page/modernize'>index.html#/page/modernize</a>. "
                "The page groups the findings of this scan into tracks (Graviton, newer generation, "
                "end of life, older patterns, database moves, self-managed to managed) with a suggested target for each, "
                "and estimated monthly savings when Cost Optimization Hub data is in the scan.")
        card = self.generateCard(pid=self.getHtmlId('Description'), html=html, cardClass='info',
                                 title='Modernize', titleBadge='', collapse=False, noPadding=False)
        return [self.generateRowWithCol(size=12, items=[[card, '']], rowHtmlAttr="data-context='description'")]

    def buildContentDetail_customPage(self):
        return []
