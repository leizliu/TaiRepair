
from typing import List, Dict, Any, Optional

class PlInfo:
    def __init__(self):
        self.id = 0
        self.edgeList = []
        self.edgeDict: dict = {}
        self.hlpList = []
        self.coefList = []
        self.bw = None
        self.tgtNodeIdx = None
        self.subOffset = None
        self.subSize = None
        self.hlpSeqList:list = []
        self.blkId = 0
        return
    
class ComAlgParam:

    def __init__(self):
        self.rsn = 9
        self.rsk = 6
        self.blkSize = 8*1024*1024
        self.nNode = 0
        self.hlpList = None
        self.tgtNodeIdx = None
        self.bwMat = None  
        self.nRackHost = None   
        self.weightMat = None   
        self.hlpIdxCodeDict = None
        return