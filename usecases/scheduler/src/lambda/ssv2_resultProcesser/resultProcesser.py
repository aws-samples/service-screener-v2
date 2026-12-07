import boto3
import json
from datetime import datetime
from dateutil.relativedelta import relativedelta
import os
import shutil
import tempfile
import openpyxl
import logging

## Initialization
SnsEmailSubject = "[AWS] Service Screener Scheduler Report"
SnsEmailBodyPrefix = "Here is your Service Screener report.\n\n"
snsPrefix = os.environ['SSV2_SNSARN_PREFIX']


successResp = {
    'statusCode': 200,
    'body': 'success'
}

SHEETS_TO_SKIP = ['Info', 'Appendix']

# No per-run state at module level: a warm Lambda reuses the module, so state kept
# here would mix one run's accounts and findings into the next run's email.
def lambda_handler(event, context):
    accounts = {}
    record = event['detail']
    region = event['region']
    targetBucket = record['bucket']['name']
    targetObject = record['object']['key']
    
    s3 = boto3.client('s3', region_name=region)
    sns = boto3.client('sns', region_name=region)
    
    filepath = targetObject.split('/')
    configId = filepath[0]
    currentDate = filepath[1]

    objs = s3.list_objects_v2(Bucket=targetBucket, Prefix=configId + '/' + currentDate + '/')
    contents = objs.get('Contents')
    for xlsx in contents:
        if xlsx.get('Key').endswith('xlsx'):
            _obj = xlsx.get('Key').split('/')
            accounts[_obj[2]] = {'currentRun': currentDate}

    # find latest available filesx
    currentDateObj = datetime.strptime(currentDate, '%Y%m%d').date()
    for x in range(3):
        prefixSearch = (currentDateObj - relativedelta(months=x)).strftime("%Y%m")
        objs = s3.list_objects_v2(Bucket=targetBucket, Prefix=configId + '/' + prefixSearch)
        contents = objs.get('Contents')
        if not contents:
            continue 

        contents.reverse()
        for file in contents:
            _file = file.get('Key')
            if _file.endswith('xlsx'):
                info = _file.split('/')
                acct = info[2]
                if acct in accounts and accounts[acct].get('previousRun') == None and info[1] != currentDate:
                    accounts[acct]['previousRun'] = info[1]

        if checkIfPreviousScanFound(accounts) == True:
            break

    html = []
    for acct, info in accounts.items():
        html.append("\n AccountId: {} \n".format(acct))
        html.append( processXlsx(s3, targetBucket, configId, acct, info) )
    
    res = sendSnsEmail(sns, configId, html)
    if res[0] == False:
        return  {
            'statusCode': 500,
            'body': res[1]
        }

    return successResp

def processXlsx(s3, targetBucket, configId, acct, info):
    tmpdir = tempfile.mkdtemp()
    try:
        currentPath = os.path.join(tmpdir, 'current.xlsx')
        latestObjname = "{}/{}/{}/workItem.xlsx".format(configId, info['currentRun'], acct)
        s3.download_file(targetBucket, latestObjname, currentPath)

        currentResults = loadXlsx(currentPath)

        hasPreviousObj = False
        previousResults = {}
        if 'previousRun' in info:
            hasPreviousObj = True
            previousPath = os.path.join(tmpdir, 'previous.xlsx')
            previousObjname = "{}/{}/{}/workItem.xlsx".format(configId, info['previousRun'], acct)
            s3.download_file(targetBucket, previousObjname, previousPath)
            previousResults = loadXlsx(previousPath)

        compared = compareXlsx(currentResults, previousResults, hasPreviousObj)
        return formatCompared(compared, hasPreviousObj)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

def loadXlsx(filename):
    """{sheet: {'obj': [finding rows], 'High': n, 'Total': n}} for one workItem.xlsx."""
    loaded = {}
    wb = openpyxl.load_workbook(filename)
    for sheetName in wb.sheetnames:
        if sheetName in SHEETS_TO_SKIP:
            continue

        results = []
        hcnt = 0
        tcnt = 0

        ws = wb[sheetName]
        for row in ws.iter_rows(min_row=2, values_only=True):
            _row = list(row)
            if _row[0] == 'Region':
                continue

            if _row[4] == 'High':
                hcnt = hcnt + 1

            del _row[5]
            tcnt = tcnt + 1

            results.append('::'.join(_row))

        loaded[sheetName] = {'obj': results, 'High': hcnt, 'Total': tcnt}
    return loaded

NO_RESULTS = {'obj': [], 'High': 0, 'Total': 0}

def compareXlsx(currentResults, previousResults, hasPreviousObj):
    data = []
    for sheets in currentResults:
        newFindings = []
        resolvedItems = []
        diffHigh = 0
        diffTotal = 0
        if hasPreviousObj:
            # A service scanned now but not last time has no previous sheet
            previous = previousResults.get(sheets, NO_RESULTS)
            diff = list(set(currentResults[sheets]['obj']) - set(previous['obj']))
            newFindings = diff
            
            diff = list(set(previous['obj']) - set(currentResults[sheets]['obj']))
            resolvedItems = diff

            diffHigh = currentResults[sheets]['High'] - previous['High']
            diffTotal = currentResults[sheets]['Total'] - previous['Total']
        
        nf = ""
        ri = ""
        if len(newFindings):
            nf = " -- " + ("\n -- ").join(newFindings)

        if len(resolvedItems):
            ri = " -- " + ("\n -- ").join(resolvedItems)

        data.append([
            sheets,
            currentResults[sheets]['High'],
            currentResults[sheets]['Total'],
            diffHigh,
            diffTotal,
            nf,
            ri,
            len(newFindings),
            len(resolvedItems)
        ])
        logging.info(data)

    return data

def formatCompared(compared, hasPreviousObj):
    row = []
    news = []
    resolved = []
    totalNew = 0
    totalResolved = 0
    for trow in compared:
        tmsg = ""
        tmsg = "{}: HIGH={} | TOTAL={}".format(trow[0], trow[1], trow[2])
        if hasPreviousObj:
            tmsg  = tmsg + " | DIFFHIGH={} | TOTALDIFF={}".format(trow[3], trow[4])
            if len(trow[5]):
                totalNew = totalNew + trow[7]
                news = news + [trow[5]]
            
            if len(trow[6]):
                totalResolved = totalResolved + trow[8]
                resolved = resolved + [trow[6]]

        row.append(tmsg)

    html = "\n".join(row)
    html = html + "\n\n"
    html = html + "\nNew Findings ({}):\n".format(totalNew)
    html = html + ''.join(news)
    html = html + "\n\n"
    html = html + "\nResolved ({}):\n".format(totalResolved)
    html = html + "\n -- ".join(resolved)

    return html


# Not in used, SNS does not support HTML unless pairing it with SES
def formatComparedHTML(compared, hasPreviousObj):

    template = "<table><thead><tr>{}</tr></thead><tbody>{}</tbody></table>"

    thead = ["Services", "# High", "# Total"]
    if hasPreviousObj:
        thead.append('# High (diff)')
        thead.append('# Total (diff)')
        thead.append("New Findings")
        thead.append("Resolved")

    theadHTML = ''.join(["<th>{}</th>".format(x) for x in thead])
    
    tbodyHTML = []
    for row in compared:
        trow = [row[0], row[1], row[2]]
        if hasPreviousObj:
            trow.append(row[3])
            trow.append(row[4])
            trow.append(row[5])
            trow.append(row[6])
        
        tbodyStr = ''.join(["<td>{}</td>".format(x) for x in trow])
        tbodyHTML.append("<tr>{}</tr>".format(tbodyStr))
    
    tbodyHTML = ''.join(tbodyHTML)
    return template.format(theadHTML, tbodyHTML)

def checkIfPreviousScanFound(accounts):
    for acct, info in accounts.items():
        if not info.get('previousRun'):
            return False

    return True

def findTopicArn(sns, topic):
    """ARN of the topic named exactly `topic`, or None. Reads every page of list_topics."""
    for page in sns.get_paginator('list_topics').paginate():
        for tp in page.get('Topics', []):
            # arn:aws:sns:<region>:<account>:<name>; a substring match would let
            # config "a" pick up config "ab"'s topic
            if tp['TopicArn'].rsplit(':', 1)[-1] == topic:
                return tp['TopicArn']
    return None

def sendSnsEmail(sns, configId, html):
    topic = snsPrefix + '-' + configId
    topicArn = findTopicArn(sns, topic)

    if topicArn is None:
        return [False, 'No SNS topic found']

    sns.publish(
        TopicArn=topicArn,
        Message= SnsEmailBodyPrefix + ''.join(html),
        Subject= SnsEmailSubject
    )

    return [True, 'Sent']


#with open('sampleS3Event.json', 'r') as f:
#    event = json.load(f)

# output = lambda_handler(event, '')
# print(output)