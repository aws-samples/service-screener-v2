from frameworks.FrameworkPageBuilder import FrameworkPageBuilder

class PBMYPageBuilder(FrameworkPageBuilder):
    def init(self):
        super().init()
        self.template = 'default'
