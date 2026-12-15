#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <iostream>
#include <cstdlib> 
#include <ctime>   
#include <set>
#include "jerasure.h"

#define talloc(type, num) (type *) malloc(sizeof(type)*(num))

static int coefArr[16];
extern "C" int* calcCoefs(int* decodeHlpIdArr, int lostIdx, int w, int rsk, int rsn){
    
    int k = rsk;
    int m = rsn - rsk;
    std::set<int> hlpIdxSet;
    for(int i = 0; i < rsk; i++){
        hlpIdxSet.insert(decodeHlpIdArr[i]);
    }
    int *matrix = talloc(int, m*k);
    int *decodeMatrix = talloc(int, k*k);
    int *inverseMatrix = talloc(int, k*k);
    for (int i = 0; i < m; i++) {
        for (int j = 0; j < k; j++) {
            matrix[i*k+j] = galois_single_divide(1, i ^ (k + j), w);
        }
    }
    memset(decodeMatrix, 0, k*k*sizeof(int));
    int cnt = 0;
    for (int idx : hlpIdxSet) {  
        if(idx < k){
            decodeMatrix[cnt*k+idx] = 1;
        }else{
            memcpy(&(decodeMatrix[cnt*k]), &(matrix[(idx-k)*k]), k*sizeof(int));
        } 
        cnt++;
    } 
    jerasure_invert_matrix(decodeMatrix, inverseMatrix, k, w);

    memset(coefArr, 0, 16);
    uint8_t tempCoef = 0;
    if(lostIdx < k){
        for(int i = 0; i < k; i++){
            coefArr[i] = uint8_t(inverseMatrix[lostIdx*k+i]);
        }
    }else{
        for(int i = 0; i < k; i++){
            for(int j = 0; j < k; j++){
                tempCoef = (uint8_t)galois_single_multiply(matrix[(lostIdx-k)*k+j], inverseMatrix[i+j*k], w);
                coefArr[i] = coefArr[i] ^ tempCoef;
            }
        }
    }
    free(matrix);
    free(decodeMatrix);
    free(inverseMatrix);
    
    return coefArr;
}
