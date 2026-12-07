import math, ast, operator

from utils.Tools import _pr
from .RdsCommon import RdsCommon

_ARITH_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
}

def _evalArithmetic(expr):
    """Evaluate a parameter formula such as '2147483648*3/4'.

    Only numbers and + - * / // are accepted. Anything else returns None.
    """
    def _ev(node):
        if isinstance(node, ast.Expression):
            return _ev(node.body)
        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _ARITH_OPS:
            return _ARITH_OPS[type(node.op)](_ev(node.left), _ev(node.right))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            v = _ev(node.operand)
            return -v if isinstance(node.op, ast.USub) else v
        raise ValueError('unsupported expression')

    if not isinstance(expr, str) or len(expr) > 200:
        return None
    try:
        return _ev(ast.parse(expr.strip(), mode='eval'))
    except (SyntaxError, ValueError, TypeError, ZeroDivisionError, RecursionError):
        return None

class RdsMssql(RdsCommon):
    def __init__(self, db, rdsClient, ctClient, cwClient):
        super().__init__(db, rdsClient, ctClient, cwClient)
        # self.loadParameterInfo()
        self.isCustom = False
        self.getMSSQLEdition()
    
    def getMSSQLEdition(self):
        engine = self.db['Engine']
        startPos = 10
        if engine.find('custom') == 0:
            startPos = 17
            self.isCustom = True
        
        self.sqlEdition = self.db['Engine'][startPos:]
        
    
    # check if MSSQL engine is Express Edition / Web Edition
    def _checkEngineHasMultiAZSupport(self):
        flaggedEngines = ['sqlserver-ex','sqlserver-web']
        engine = self.db['Engine']
        
        if engine in flaggedEngines:
            # print("instance flagged: multiAZ not supported")
            self.results['MSSQL__EngineHasMultiAZSupport'] = [-1,engine]

    def _checkEntSpecs(self):
        # if engine.find('sqlserver') != -1:
        ## Skip RDS Custom checks on this
        if self.isCustom:
            return
        if self.sqlEdition in ['ex', 'web']:
            self.results['MSSQL_EditionIsWebOrExpress'] = [-1, self.sqlEdition]
            return

    def _checkEntSpecs(self):
        if self.sqlEdition == 'ee':
            if self.instInfo['specification']['vcpu'] <= 48 or self.instInfo['specification']['memoryInGiB'] <= 128:
                self.results['MSSQL__EEUnderSize'] = [-1, self.db['DBInstanceClass']]
            
    def _checkNonEntSpecs(self):
        if not self.sqlEdition == 'ee':
            if self.instInfo['specification']['vcpu'] > 48 or self.instInfo['specification']['memoryInGiB'] > 128:
                self.results['MSSQL__EditionOversize'] = [-1, self.db['DBInstanceClass'] + ' :: ' + self.sqlEdition]
                
    def _checkEnt2017OrAbove(self):
        if self.sqlEdition == 'ee':
            y = self.enginePatches['DBEngineVersionDescription'][11:15]
            if int(y) >= 2017:
                self.results['MSSQL__EE2017'] = [-1, self.enginePatches['DBEngineVersionDescription']]
    
    def _checkParamCostThresholdParallelism(self):
        if self.isCustom:
            return
        
        costT = self.dbParams['cost threshold for parallelism']
        recommendedThreshold = 50
        defaultThreshold = 5
        if int(costT) <= defaultThreshold:
            self.results['MSSQL__ParamCostThresholdTooLow'] = [-1, "Recommended: >{}<br>Current:{}".format(recommendedThreshold, costT)]
    
    @staticmethod
    def _paramToNumber(value):
        # RDS returns parameter values as strings; accept int, float or a numeric string
        if isinstance(value, bool):
            return None
        if isinstance(value, str):
            try:
                value = float(value.strip())
            except ValueError:
                return None
        if not isinstance(value, (int, float)) or not math.isfinite(value):
            return None
        return value

    def _checkParamMaxServerMemory(self):
        if self.isCustom:
            return
        
        ## Calculate max server memory:
        GbToKbRatio = 1024*1024
        # total_RAM - (memory_for_the_OS + MemoryToLeave)
        memTotal = self.instInfo['specification']['memoryInGiB']
        memOS = 1 # 1GB
        memMTL = 0
        
        if memTotal <= 16:
            memMTL = math.floor(memTotal / 4)
        else: # > 16
            fix = 4 # 16/4
            memRemain = math.floor((memTotal - 16) / 8)
            memMTL = fix + memRemain
        
        memRecommend = memTotal - (memOS + memMTL)
        
        memInKBytes = self.instInfo['specification']['memoryInGiB'] * GbToKbRatio
        
        maxMemorySettings = self.dbParams.get('max server memory (mb)')
        if isinstance(maxMemorySettings, str) and 'DBInstanceClassMemory' in maxMemorySettings:
            maxMemorySettings = maxMemorySettings.replace("{", "")
            maxMemorySettings = maxMemorySettings.replace("}", "")
            
            # Safely evaluate arithmetic expression with DBInstanceClassMemory
            # memInKBytes is bytes/1024, so an MB formula yields GiB here
            maxMemorySettings = maxMemorySettings.replace("DBInstanceClassMemory", str(memInKBytes))
            maxMemorySettings = _evalArithmetic(maxMemorySettings)
            if maxMemorySettings is None or maxMemorySettings == 0:
                return
        else:
            # A plain value ("2147483647", 4096, 4096.0) is in MB; use GiB like memRecommend
            maxMemorySettings = self._paramToNumber(maxMemorySettings)
            if maxMemorySettings is None:
                return
            maxMemorySettings = maxMemorySettings / 1024
        
        if not isinstance(maxMemorySettings, (int, float)) or isinstance(maxMemorySettings, bool) or maxMemorySettings <= 0:
            return
        
        ## Need to be review
        diff = (memRecommend - maxMemorySettings)/maxMemorySettings
        
        if maxMemorySettings > memRecommend and diff < -0.1:
            self.results['MSSQL__ParamMaxMemoryTooHigh'] = [-1, "Recommended: {}<br>current: {}<br>diff: {}%".format(memRecommend, maxMemorySettings, round(diff*100, 2))]
        elif (memTotal <= 16 and diff > 0.2) or (memTotal > 16 and diff > 0.3):
            self.results['MSSQL__ParamMaxMemoryTooLow'] = [-1, "Recommended: {}<br>current: {}<br>diff: {}%".format(memRecommend, maxMemorySettings, round(diff*100, 2))]
    
    def _checkParamMaxDOP(self):
        if self.isCustom:
            return
        
        maxDegreeParallism = self.dbParams['max degree of parallelism']
        if maxDegreeParallism == 0:
            self.results['MSSQL__ParamMaxDegreeParallism'] = [-1, 0]