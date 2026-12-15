import numpy as np
import networkx as nx
from ComStruct import PlInfo, ComAlgParam
import math
import copy
import heapq
from typing import Dict, Any, Optional, List
import time
import ctypes
lib = ctypes.CDLL("./calcCoef.so")

class SchPathResult:
    def __init__(self, sltEdgesDict, hlpSet, nodeBwDict):
        self.sltEdgesDict = sltEdgesDict
        self.hlpSet = hlpSet
        self.nodeBwDict = nodeBwDict
        
class RoutePath:
    def __init__(self):
        self.spr:SchPathResult = None
        self.edgeDict: dict = None
        self.pathBw = math.inf

class TaiRepair:
    def __init__(self):
        self.nNode = 0
        self.tgtNodeIdx = 0
        self.inf = 1000000000
        self.rsn = 9
        self.rsk = 6
        self.blkSize = 8 * 1024 * 1024
        self.bwDict: Dict[int, Dict[int, Any]]
        self.bwDict = {}
        self.inLinkDict: Dict[int,list] = {}
        self.nodeNameList = []
        self.hlpSet = None
        self.resList: list[PlInfo] = []
        self.hlpIdxCodeDict = None
        return
    
    def initByComParam(self, comParam:ComAlgParam):
        self.rsn = comParam.rsn
        self.rsk = comParam.rsk
        self.blkSize = comParam.blkSize
        self.nNode = comParam.nNode
        self.hlpSet = set(comParam.hlpList)
        self.tgtNodeIdx = comParam.tgtNodeIdx
        self.initBwDictByMat(copy.deepcopy(comParam.bwMat))
        self.bwMat = copy.deepcopy(comParam.bwMat)
        self.initGraph(comParam)
        self.hlpIdxCodeDict = comParam.hlpIdxCodeDict
        return

    def initGraph(self, comParam:ComAlgParam):
        self.G = nx.DiGraph()
        edges = []
        for i in range(self.nNode):
            for j in range(self.nNode):
                if comParam.bwMat[i][j] > 0:
                    if comParam.weightMat is None:
                        edges.append((i, j, 1))
                    else:
                        edges.append((i, j, comParam.weightMat[i][j]))
        for u, v, w in edges:
            self.G.add_edge(u, v, weight=w)
        return
    
    def initBwDictByMat(self, bwMat):
        for i in range(self.nNode):
            self.inLinkDict[i] = []

        for i in range(self.nNode):
            self.bwDict[i] = {}
            for j in range(self.nNode):
                if bwMat[i][j] > 0:
                    self.bwDict[i][j] = bwMat[i][j]
                    self.inLinkDict[j].append(i)
        return 
    
    def computeHlpUpbw(self, avlHlpSet:set, hlpAvlUpbwDict:dict):
        upbwSum = 0
        hlpUpbwDict = {}
        hlpUpbwList = []
        maxUpbw = 0
        for hlpIdx in avlHlpSet:
            upbw = sum(self.bwDict[hlpIdx].values())
            hlpUpbwList.append(upbw)
            hlpUpbwDict[hlpIdx] = upbw
            upbwSum = upbwSum + upbw

        self.del1 = int(sum(hlpUpbwList) / self.rsk)

        hlpUpbwList.sort()
        hlpUpbwList = hlpUpbwList[::-1]
        maxUpbw = hlpUpbwList[0]

        if hlpUpbwList[self.rsk - 1] == 0:
            return 0
        
        if len(avlHlpSet) > self.rsk:
            tempK = self.rsk
            while upbwSum < tempK * maxUpbw:
                delIdx = 0
                for i in range(len(hlpUpbwList)):
                    if hlpUpbwList[i] == maxUpbw:
                        delIdx = delIdx + 1
                        upbwSum = upbwSum - hlpUpbwList[i]
                    else:
                        break
                hlpUpbwList = hlpUpbwList[delIdx:]
                tempK = tempK - delIdx
                maxUpbw = hlpUpbwList[0]
            maxUpbw = upbwSum / tempK
        else:
            maxUpbw = hlpUpbwList[-1]

        for hlpIdx in hlpUpbwDict.keys():
            if hlpUpbwDict[hlpIdx] > maxUpbw:
                hlpUpbwDict[hlpIdx] = maxUpbw
        hlpAvlUpbwDict.clear()
        for hlpIdx in hlpUpbwDict.keys():
            hlpAvlUpbwDict[hlpIdx] = hlpUpbwDict[hlpIdx]

        return maxUpbw
    
    def findIgnoredNodes(self, hlpAvlUpbwDict:dict):
        n = len(hlpAvlUpbwDict) - self.rsk
        if n == 0:
            return []
        min_n_keys = heapq.nsmallest(n, 
                                     hlpAvlUpbwDict, 
                                     key=hlpAvlUpbwDict.get)     

        return min_n_keys
      
    def dijkstra_cost_sigma(self, G, source, theta, weight='weight', target_set=None):
        dist = {source: 0}
        sigma = {source: theta[source]}
        pred = {source: None}
        pq = [(0, theta[source], source)]

        while pq:
            d, s, u = heapq.heappop(pq)
            if (d, s) > (dist[u], sigma[u]):
                continue
            if target_set is not None and u in target_set:
                return dist, sigma, pred, u
            for _, v, w in G.out_edges(u, data=weight):
                nd = d + w
                ns = s if s < theta[v] else theta[v]
                if v not in dist or nd < dist[v] or (nd == dist[v] and ns < sigma[v]):
                    dist[v] = nd
                    sigma[v] = ns
                    pred[v] = u
                    heapq.heappush(pq, (nd, ns, v))

        return dist, sigma, pred, None  


    def reconstruct_path(self, pred, source, target):
        if target not in pred:
            return None
        path = [target]
        while path[-1] != source:
            path.append(pred[path[-1]])
        return path[::-1]

    def reconstruct_tree(self, G, H, r, weight='weight'):
        H = list(dict.fromkeys(H))

        total_weight = sum(w for _, _, w in G.edges(data=weight))

        theta = {v: 0 for v in G.nodes()}
        for h in H:
            dist_h = nx.single_source_dijkstra_path_length(G, h, weight=weight)
            for v in G.nodes():
                theta[v] += dist_h[v] if v in dist_h else total_weight

        T = nx.DiGraph()
        T.add_node(r)
        tree_nodes = {r}

        covered = set()
        if r in H:
            covered.add(r)

        while len(covered) < len(H):
            candidates = []

            for h in H:
                if h in covered or h not in G:
                    continue              

                dist, sigma_map, pred, best_t = self.dijkstra_cost_sigma(
                    G, h, theta, weight, target_set=tree_nodes)
                if best_t is None:
                    continue
                best_cost = dist[best_t]
                sigma = sigma_map[best_t]
                best_path = self.reconstruct_path(pred, h, best_t)

                candidates.append((sigma, best_cost, h, best_path))

            if not candidates:
                break

            candidates.sort(key=lambda x: (x[0], x[1]))
            sigma, cost, h_best, best_path = candidates[0]

            for i in range(len(best_path) - 1):
                u, v = best_path[i], best_path[i + 1]
                T.add_edge(u, v, **{weight: G[u][v][weight]})
            tree_nodes.update(best_path)


            for h in H:
                if h in tree_nodes:
                    covered.add(h)

        return T, theta


    
    def buildRoutingPath2(self, bwDict, hlpSet:set, 
                          hlpAvlUpbwDict:dict=None, ignoredIdxList=None):
        H = list(hlpSet)
        r = self.tgtNodeIdx
        routePath = RoutePath()
        G_temp = copy.deepcopy(self.G)

        edges_to_remove = [(u, v) for u, v in G_temp.edges() 
                           if u in ignoredIdxList or v in ignoredIdxList]
        G_temp.remove_edges_from(edges_to_remove)

        T, theta = self.reconstruct_tree(G_temp, H, r)
        hlpSet2 = copy.deepcopy(hlpSet)
        hlpCnt = 0
        for u, v, d in T.edges(data=True):
            if u in hlpSet:
                hlpSet2.remove(u)
                hlpCnt = hlpCnt + 1
        routePath.spr = SchPathResult(None, hlpSet2, None)
        if len(hlpSet) != hlpCnt:
            return routePath
        routePath.pathBw = math.inf
        routePath.edgeDict = {}
        for u, v, d in T.edges(data=True):   
            routePath.edgeDict[u] = v 
            if routePath.pathBw > bwDict[u][v]:
                routePath.pathBw = bwDict[u][v]
        for hlpIdx in hlpSet:
            if routePath.pathBw > hlpAvlUpbwDict[hlpIdx]:
                routePath.pathBw = hlpAvlUpbwDict[hlpIdx]
        return routePath
    
    def computePathWidth(self, hlpAvlUpbwDict:dict, linkBwCons):
        upbwList = list(hlpAvlUpbwDict.values())
        if len(upbwList) < self.rsk:
            return 0
        if len(upbwList) == self.rsk:
            u_k = 0
        else:
            u_k = sorted(upbwList)[::-1][self.rsk]
        delta = sum(upbwList)/self.rsk - u_k
        return min(delta, linkBwCons)
    
    def assignSubblk(self):
        repairBw = 0
        plInfo: PlInfo
        for plInfo in self.resList:
            repairBw = repairBw + plInfo.bw
        subSize = 0
        tempSize = 0
        for idx in range(1, len(self.resList)):
            subSize = math.floor(self.blkSize * self.resList[idx].bw / repairBw)
            if subSize == 0:
                subSize = 1
            tempSize = tempSize +  subSize
            self.resList[idx].subSize = subSize
        self.resList[0].subSize = self.blkSize - tempSize
        subOffset = 0
        for idx in range(len(self.resList)):
            self.resList[idx].subOffset = subOffset
            subOffset = subOffset + self.resList[idx].subSize
        return

    def calcCoefList(self, hlpIdList, failedNode):
        lib.calcCoefs.argtypes = (ctypes.POINTER(ctypes.c_int), ctypes.c_int, ctypes.c_int, 
                                  ctypes.c_int, ctypes.c_int) 
        lib.calcCoefs.restype = ctypes.POINTER(ctypes.c_int)

        cList = []
        for hlpId in hlpIdList:
            cList.append(self.nodeCidDict[hlpId])
        c_arr = (ctypes.c_int * len(cList))(*cList) 
        arr_ptr = lib.calcCoefs(c_arr, self.nodeCidDict[failedNode], 8, self.rsk, self.rsn)
        cidArr = np.array(cList)
        sorted_indices = np.argsort(cidArr)
        CoefList = []
        for idx in sorted_indices:
            CoefList.append(arr_ptr[idx])
        return CoefList    

    def forward(self):
        avlHlpSet:set = copy.deepcopy(self.hlpSet)
        hlpAvlUpbwDict: dict = {}
        maxUpbw = self.computeHlpUpbw(avlHlpSet, hlpAvlUpbwDict)
        if maxUpbw == 0:
            return
        plId = 0
        plCnt = 0
        while True:
            ignoredIdxList = self.findIgnoredNodes(hlpAvlUpbwDict)
            tempBwDict = copy.deepcopy(self.bwDict)
            for ignIdx in ignoredIdxList:
                for nodeIdx in tempBwDict[ignIdx]:
                    tempBwDict[ignIdx][nodeIdx] = 0
            subHlpSet = avlHlpSet - set(ignoredIdxList)
            rp = self.buildRoutingPath2(tempBwDict, subHlpSet, hlpAvlUpbwDict, ignoredIdxList)
            if rp.spr.hlpSet:
                for i in rp.spr.hlpSet:
                    avlHlpSet.remove(i)
                    for j in self.bwDict[i].keys():
                        self.bwDict[i][j] = 0
                    edges_to_remove = [(u, v) for u, v in self.G.edges() if u == i or v == i]
                    self.G.remove_edges_from(edges_to_remove)
                if len(avlHlpSet) < self.rsk:
                    break
                else:
                    self.computeHlpUpbw(avlHlpSet, hlpAvlUpbwDict)
                    continue
            else:
                plId = plId + 1
                pathWidth = self.computePathWidth(hlpAvlUpbwDict, rp.pathBw)
                if pathWidth == 0:
                    return
                plInfo = PlInfo()
                plInfo.bw = int(pathWidth)
                plInfo.tgtNodeIdx = self.tgtNodeIdx
                plInfo.edgeDict = rp.edgeDict
                plInfo.hlpList = list(avlHlpSet - set(ignoredIdxList))

                if self.hlpIdxCodeDict != None:
                    hlpCodeIdxList = []
                    for hcIdx in plInfo.hlpList:
                        hlpCodeIdxList.append(self.hlpIdxCodeDict[hcIdx])
                    tgtCodeIdx = self.hlpIdxCodeDict[self.tgtNodeIdx]
                    plInfo.coefList = self.calcCoefList(hlpCodeIdxList, tgtCodeIdx)

                plInfo.id = plId
                if plInfo.bw >= 1:
                    self.resList.append(plInfo)

                donwLinkBw0 = 0
                for nodeIdx in self.inLinkDict[self.tgtNodeIdx]:
                    donwLinkBw0 = donwLinkBw0 + self.bwDict[nodeIdx][self.tgtNodeIdx]
                for i in rp.edgeDict.keys():
                    j = rp.edgeDict[i]
                    self.bwDict[i][j] = self.bwDict[i][j] - pathWidth
                    if self.bwDict[i][j] < 1:
                        self.bwDict[i][j] = 0
                        self.G.remove_edge(i, j)
                donwLinkBw = 0
                for nodeIdx in self.inLinkDict[self.tgtNodeIdx]:
                    donwLinkBw = donwLinkBw + self.bwDict[nodeIdx][self.tgtNodeIdx]

                if donwLinkBw < 1:
                    break
                delAvlHlpIdxList = []
                for hlpIdx in avlHlpSet:
                    upbw = sum(self.bwDict[hlpIdx].values())
                    hlpAvlUpbwDict[hlpIdx] = upbw
                    if upbw == 0:
                        delAvlHlpIdxList.append(hlpIdx)
                for idx in delAvlHlpIdxList:
                    avlHlpSet.remove(idx)
                    hlpAvlUpbwDict.pop(idx)
                if len(avlHlpSet) < self.rsk:
                    break

        
        self.assignSubblk()
        return
