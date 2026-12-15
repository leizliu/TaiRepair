#include <core.p4>
// #if __TARGET_TOFINO__ == 2
// #include <t2na.p4>
// #else
// #include <tna.p4>
// #endif

#include <tna.p4>

const bit<16> TYPE_IPV4 = 0x0800;
const bit<16> TYPE_ARP  = 0x0806;

/* IP protocols */
const bit<8> IP_PROTOCOLS_ICMP       =   1;
const bit<8> IP_PROTOCOLS_IGMP       =   2;
const bit<8> IP_PROTOCOLS_IPV4       =   4;
const bit<8> IP_PROTOCOLS_TCP        =   6;
const bit<8> IP_PROTOCOLS_UDP        =  17;
const bit<8> IP_PROTOCOLS_IPV6       =  41;
const bit<8> IP_PROTOCOLS_GRE        =  47;
const bit<8> IP_PROTOCOLS_IPSEC_ESP  =  50;
const bit<8> IP_PROTOCOLS_IPSEC_AH   =  51;
const bit<8> IP_PROTOCOLS_ICMPV6     =  58;
const bit<8> IP_PROTOCOLS_EIGRP      =  88;
const bit<8> IP_PROTOCOLS_OSPF       =  89;
const bit<8> IP_PROTOCOLS_PIM        = 103;
const bit<8> IP_PROTOCOLS_VRRP       = 112;

#define UDP_RS_PORT 50086
#define UDP_COM_PORT 50085
#define DATA_BIT_WIDTH 32
#define DATA_NUMBER 80
#define FRAME_TYPE_DATA 1

/*
 * Define the headers the program will recognize
 */

/*
 * Standard ethernet header
 */
typedef bit<9>  egressSpec_t;
typedef bit<48> macAddr_t;
typedef bit<32> ip4Addr_t;

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header arp_t {
    bit<16> hw_type;
    bit<16> proto_type;
    bit<8> hw_addr_len;
    bit<8> proto_addr_len;
    bit<16> opcode;
    bit<48> srcMacAddr;
    bit<32> srcIpAddr;
    bit<48> dstMacAddr;
    bit<32> dstIpAddr;
}


header ipv4_t {
    bit<4>    version;
    bit<4>    ihl;
    bit<8>    diffserv;
    bit<16>   total_len;
    bit<16>   identification;
    bit<3>    flags;
    bit<13>   frag_offset;
    bit<8>    ttl;
    bit<8>    protocol;
    bit<16>   hdr_checksum;
    ip4Addr_t srcAddr;
    ip4Addr_t dstAddr;
}

header udp_t{
    bit<16> srcPort;
    bit<16> dstPort;
    bit<16> length;
    bit<16> checksum;
}

header p4type_t{
    bit<8> type;
}

header p4ctrl_t{
    bit<8> retxCode;
    bit<8> nodeId;
    bit<8> recirCnt;
    bit<16> regId;
    bit<32> offset;
}

header p4idle_t{
    bit<128> data0;
    bit<128> data1;
    bit<128> data2;
    bit<128> data3;
    bit<128> data4;
    bit<128> data5;
    bit<32>  data6;
    // bit<64>  data6;
}

header p4agg_t{
    bit<32> data0;
    bit<32> data1;
    bit<32> data2;
    bit<32> data3;
    bit<32> data4;
    bit<32> data5;
    bit<32> data6;
    bit<32> data7;
    bit<32> data8;
    bit<32> data9;
    bit<32> data10;
    bit<32> data11;
    bit<32> data12;
    bit<32> data13;
    bit<32> data14;
    bit<32> data15;
    bit<32> data16;
    bit<32> data17;
    bit<32> data18;
    bit<32> data19;
    bit<32> data20;
    bit<32> data21;
    bit<32> data22;
    bit<32> data23;
    bit<32> data24;
    // bit<32> data25;
}

struct header_t {
    ethernet_t  ethernet;
    arp_t       arp;
    ipv4_t      ipv4;
    udp_t       udp;
    p4type_t    p4type;
    p4ctrl_t    p4ctrl;
    p4idle_t    p4idle1;
    p4idle_t    p4idle2;
    p4idle_t    p4idle3;
    p4agg_t     p4agg;
}


struct metadata_t {
    bit<32> dstIpAddr;
    bit<32> regId;
    bit<8> eightBitsZero;
    bit<8> plId;    
    bit<8> resCnt;
    bit<8> plMaxCnt;
    bit<4> rackId;
    bit<32> offset;
}

struct empty_header_t {}

struct empty_metadata_t {}

parser TofinoIngressParser(
        packet_in pkt,
        out ingress_intrinsic_metadata_t ig_intr_md) {
    state start {
        pkt.extract(ig_intr_md);
        transition select(ig_intr_md.resubmit_flag) {
            1 : parse_resubmit;
            0 : parse_port_metadata;
        }
    }

    state parse_resubmit {
        transition reject;
    }

    state parse_port_metadata {
        pkt.advance(PORT_METADATA_SIZE);
        transition accept;
    }
}

// ---------------------------------------------------------------------------
// Ingress parser
// ---------------------------------------------------------------------------
parser SwitchIngressParser(
        packet_in pkt,
        out header_t hdr,
        out metadata_t ig_md,
        out ingress_intrinsic_metadata_t ig_intr_md) {

    TofinoIngressParser() tofino_parser;

    state start {
        tofino_parser.apply(pkt, ig_intr_md);
        transition parse_ethernet;
    }

    state parse_ethernet {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            TYPE_ARP:  parse_arp;
            default: accept;
        }
    }

    state parse_arp {
        pkt.extract(hdr.arp);
        transition accept;
    }

    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            IP_PROTOCOLS_UDP: parse_udp;
            default: accept;
        }
    }

    state parse_udp {
        pkt.extract(hdr.udp);
        transition select(hdr.udp.dstPort) {
            UDP_RS_PORT: parse_p4type;
            default: accept;
        }
    }

    state parse_p4type {
        pkt.extract(hdr.p4type);
        transition select(hdr.p4type.type) {
            FRAME_TYPE_DATA: parse_p4ctrl;
            default: accept;
        }
    }

    state parse_p4ctrl{
        pkt.extract(hdr.p4ctrl);
        transition parse_p4agg;

    }

    state parse_p4agg{
        pkt.extract(hdr.p4agg);
        transition parse_p4idle1;
    }

    state parse_p4idle1{
        pkt.extract(hdr.p4idle1);
        transition parse_p4idle2;
    }

    state parse_p4idle2{
        pkt.extract(hdr.p4idle2);
        transition parse_p4idle3;
    }

    state parse_p4idle3{
        pkt.extract(hdr.p4idle3);
        transition accept;
    }
}

control SwitchIngress(
        inout header_t hdr,
        inout metadata_t ig_md,
        in ingress_intrinsic_metadata_t ig_intr_md,
        in ingress_intrinsic_metadata_from_parser_t ig_prsr_md,
        inout ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md,
        inout ingress_intrinsic_metadata_for_tm_t ig_tm_md) {

    Register<bit<32>, bit<16>>(32768, 0) regRes0;
    Register<bit<32>, bit<16>>(32768, 0) regRes1;
    Register<bit<32>, bit<16>>(32768, 0) regRes2;
    Register<bit<32>, bit<16>>(32768, 0) regRes3;
    Register<bit<32>, bit<16>>(32768, 0) regRes4;
    Register<bit<32>, bit<16>>(32768, 0) regRes5;
    Register<bit<32>, bit<16>>(32768, 0) regRes6;
    Register<bit<32>, bit<16>>(32768, 0) regRes7;
    Register<bit<32>, bit<16>>(32768, 0) regRes8;
    Register<bit<32>, bit<16>>(32768, 0) regRes9;
    Register<bit<32>, bit<16>>(32768, 0) regRes10;
    Register<bit<32>, bit<16>>(32768, 0) regRes11;
    Register<bit<32>, bit<16>>(32768, 0) regRes12;
    Register<bit<32>, bit<16>>(32768, 0) regRes13;
    Register<bit<32>, bit<16>>(32768, 0) regRes14;
    Register<bit<32>, bit<16>>(32768, 0) regRes15;
    Register<bit<32>, bit<16>>(32768, 0) regRes16;
    Register<bit<32>, bit<16>>(32768, 0) regRes17;
    Register<bit<32>, bit<16>>(32768, 0) regRes18;
    Register<bit<32>, bit<16>>(32768, 0) regRes19;
    Register<bit<32>, bit<16>>(32768, 0) regRes20;
    Register<bit<32>, bit<16>>(32768, 0) regRes21;
    Register<bit<32>, bit<16>>(32768, 0) regRes22;
    Register<bit<32>, bit<16>>(32768, 0) regRes23;
    Register<bit<32>, bit<16>>(32768, 0) regRes24;
    // Register<bit<32>, bit<16>>(32768, 0) regRes25;


    Register<bit<8>, bit<16>>(32768, 0) regResCnt;
    Register<bit<8>, bit<16>>(32768, 0) regRetxCode;

    Register<bit<32>, bit<16>>(32768, 0) regOffset;
    Register<bit<8>, bit<16>>(32768, 0) regSynFlag;


    //ig_md.resCnt
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes0) regRes0UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data0;}else{val = val^hdr.p4agg.data0;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes1) regRes1UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data1;}else{val = val^hdr.p4agg.data1;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes2) regRes2UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data2;}else{val = val^hdr.p4agg.data2;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes3) regRes3UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data3;}else{val = val^hdr.p4agg.data3;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes4) regRes4UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data4;}else{val = val^hdr.p4agg.data4;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes5) regRes5UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data5;}else{val = val^hdr.p4agg.data5;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes6) regRes6UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data6;}else{val = val^hdr.p4agg.data6;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes7) regRes7UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data7;}else{val = val^hdr.p4agg.data7;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes8) regRes8UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data8;}else{val = val^hdr.p4agg.data8;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes9) regRes9UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data9;}else{val = val^hdr.p4agg.data9;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes10) regRes10UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data10;}else{val = val^hdr.p4agg.data10;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes11) regRes11UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data11;}else{val = val^hdr.p4agg.data11;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes12) regRes12UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data12;}else{val = val^hdr.p4agg.data12;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes13) regRes13UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data13;}else{val = val^hdr.p4agg.data13;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes14) regRes14UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data14;}else{val = val^hdr.p4agg.data14;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes15) regRes15UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data15;}else{val = val^hdr.p4agg.data15;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes16) regRes16UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data16;}else{val = val^hdr.p4agg.data16;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes17) regRes17UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data17;}else{val = val^hdr.p4agg.data17;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes18) regRes18UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data18;}else{val = val^hdr.p4agg.data18;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes19) regRes19UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data19;}else{val = val^hdr.p4agg.data19;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes20) regRes20UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data20;}else{val = val^hdr.p4agg.data20;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes21) regRes21UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data21;}else{val = val^hdr.p4agg.data21;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes22) regRes22UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data22;}else{val = val^hdr.p4agg.data22;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes23) regRes23UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data23;}else{val = val^hdr.p4agg.data23;}rv = val;}};
    RegisterAction<bit<32>, bit<16>, bit<32>>(regRes24) regRes24UpdateAction={
        void apply(inout bit<32> val, out bit<32> rv) {
            if(ig_md.resCnt == 1){val=hdr.p4agg.data24;}else{val = val^hdr.p4agg.data24;}rv = val;}};
    // RegisterAction<bit<32>, bit<16>, bit<32>>(regRes25) regRes25UpdateAction={
    //     void apply(inout bit<32> val, out bit<32> rv) {
    //         if(ig_md.resCnt == 1){val=hdr.p4agg.data25;}else{val = val^hdr.p4agg.data25;}rv = val;}};

    RegisterAction<bit<32>, bit<16>, bit<32>>(regOffset) regOffsetUpdateAction={
        void apply(inout bit<32> val, out bit<32> rv){
            if(ig_md.resCnt == 1){val=hdr.p4ctrl.offset; } rv = val;}
    };

    RegisterAction<bit<8>, bit<16>, bit<8>>(regSynFlag) regSynFlagUpdateAction={
        void apply(inout bit<8> val, out bit<8> rv){
            if(ig_md.resCnt == 1){val=hdr.p4ctrl.recirCnt; }
            else{val = val|hdr.p4ctrl.recirCnt;}
            rv = val;}
    };

    RegisterAction<bit<8>, bit<16>, bit<8>>(regResCnt) regResCntUpdateAction = {
        void apply(inout bit<8> val, out bit<8> rv) {
            if(val == ig_md.plMaxCnt){ val = 1; }
            else{ val = val + 1;  }
            rv = val;
        }};
    RegisterAction<bit<8>, bit<16>, bit<8>>(regResCnt) regResCntSetOneAction = {
        void apply(inout bit<8> val, out bit<8> rv) {val = 1;rv = val;}};

    RegisterAction<bit<8>, bit<16>, bit<8>>(regRetxCode) regRetxCodeAction = {
        void apply(inout bit<8> val, out bit<8> rv) {rv = val;val = hdr.p4ctrl.retxCode;}};


    action recirculate(bit<7> recirc_port) {
        ig_tm_md.ucast_egress_port[8:7] = ig_intr_md.ingress_port[8:7];
        ig_tm_md.ucast_egress_port[6:0] = recirc_port;
    }
    
    action actIpv4Forward(PortId_t port) {
        ig_tm_md.ucast_egress_port = port;
    }

    action miss() {
        ig_dprsr_md.drop_ctl = 0x1; 
    }

    action actGetPlMaxCnt(bit<8> maxCnt){
        ig_md.plMaxCnt = maxCnt;
    }

    action actAggForward(PortId_t port){

        ig_tm_md.ucast_egress_port = port;
    }


    table tblGetPlMaxCnt{
        actions = {
            actGetPlMaxCnt;
            miss;
        }
        key = {
            ig_md.plId : exact;
        }
        size = 256;
        const default_action = miss;
    }
        
    table tblAggForward{
        actions = {
            actAggForward;
            miss;
        }
        key = {
            ig_md.plId: exact;
        }
        size = 256;
        const default_action = miss;
    }

    table tblIpv4Forward {

        actions = {
            actIpv4Forward;
            miss;
        }
        key = {  
            ig_md.dstIpAddr : exact;
        }
        size = 256;
        const default_action = miss;
    }
    
    apply{
        if(hdr.p4agg.isValid()){
            ig_md.eightBitsZero = 8w0;
            bit<8> retxCode;
            ig_md.dstIpAddr = hdr.ipv4.dstAddr;
            ig_md.plId = (bit<8>)(hdr.p4ctrl.regId>>11);
            
            tblGetPlMaxCnt.apply();            
            retxCode = regRetxCodeAction.execute(hdr.p4ctrl.regId);
            
            if(retxCode == hdr.p4ctrl.retxCode){
                ig_md.resCnt = regResCntUpdateAction.execute(hdr.p4ctrl.regId);
            }else{
                ig_md.resCnt = regResCntSetOneAction.execute(hdr.p4ctrl.regId);
            }
            
            hdr.p4agg.data0 = regRes0UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data1 = regRes1UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data2 = regRes2UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data3 = regRes3UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data4 = regRes4UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data5 = regRes5UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data6 = regRes6UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data7 = regRes7UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data8 = regRes8UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data9 = regRes9UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data10 = regRes10UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data11 = regRes11UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data12 = regRes12UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data13 = regRes13UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data14 = regRes14UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data15 = regRes15UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data16 = regRes16UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data17 = regRes17UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data18 = regRes18UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data19 = regRes19UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data20 = regRes20UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data21 = regRes21UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data22 = regRes22UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data23 = regRes23UpdateAction.execute(hdr.p4ctrl.regId);
            hdr.p4agg.data24 = regRes24UpdateAction.execute(hdr.p4ctrl.regId);
            // hdr.p4agg.data25 = regRes25UpdateAction.execute(hdr.p4ctrl.regId);

            ig_md.offset = regOffsetUpdateAction.execute(hdr.p4ctrl.regId);
            if(ig_md.offset != hdr.p4ctrl.offset){
                hdr.p4ctrl.recirCnt = hdr.p4ctrl.recirCnt | 0x10;
            }
            bit<8> tempSynFlag = 0;
            tempSynFlag = regSynFlagUpdateAction.execute(hdr.p4ctrl.regId);
            tempSynFlag = tempSynFlag & 0xF0;
            hdr.p4ctrl.recirCnt = tempSynFlag | hdr.p4ctrl.recirCnt;

            bit<8> tempRecirCnt = hdr.p4ctrl.recirCnt & 0x0F;
            if(tempRecirCnt == 3){
                hdr.p4ctrl.recirCnt = hdr.p4ctrl.recirCnt & 0xF0;
                hdr.p4ctrl.regId[1:0] = 0;
                if(ig_md.resCnt == ig_md.plMaxCnt){
                    
                    tblAggForward.apply();
                }else{
                    ig_dprsr_md.drop_ctl = 0x1; 
                }
            }
            else{
                hdr.p4ctrl.recirCnt = hdr.p4ctrl.recirCnt + 1;
                hdr.p4ctrl.regId = hdr.p4ctrl.regId + 1;
                recirculate(68);
            }

        }else if(hdr.arp.isValid()){
            ig_md.dstIpAddr = hdr.arp.dstIpAddr;
            tblIpv4Forward.apply();
        }
        else{
            ig_md.dstIpAddr = hdr.ipv4.dstAddr;
            tblIpv4Forward.apply();
        }

        ig_tm_md.bypass_egress = 1w1;
    }

}

// ---------------------------------------------------------------------------
// Ingress Deparser
// ---------------------------------------------------------------------------
control SwitchIngressDeparser(
        packet_out pkt,
        inout header_t hdr,
        in metadata_t ig_md,
        in ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md) {

    Checksum() udp_checksum;
    Checksum() ipv4_checksum;
    apply {

        if (hdr.p4agg.isValid()) {

            hdr.ipv4.hdr_checksum = ipv4_checksum.update(
                {hdr.ipv4.version,
                 hdr.ipv4.ihl,
                 hdr.ipv4.diffserv,
                 hdr.ipv4.total_len,
                 hdr.ipv4.identification,
                 hdr.ipv4.flags,
                 hdr.ipv4.frag_offset,
                 hdr.ipv4.ttl,
                 hdr.ipv4.protocol,
                 hdr.ipv4.srcAddr,
                 hdr.ipv4.dstAddr});

            hdr.udp.checksum = udp_checksum.update({
                hdr.ipv4.srcAddr,
                hdr.ipv4.dstAddr,
                ig_md.eightBitsZero,
                hdr.ipv4.protocol,
                hdr.udp.length,
                hdr.udp.srcPort,
                hdr.udp.dstPort,
                hdr.udp.length,
                hdr.p4type.type,
                hdr.p4ctrl.retxCode,
                hdr.p4ctrl.nodeId,
                hdr.p4ctrl.recirCnt,
                hdr.p4ctrl.regId,
                hdr.p4ctrl.offset,
                hdr.p4idle1.data0,
                hdr.p4idle1.data1,
                hdr.p4idle1.data2,
                hdr.p4idle1.data3,
                hdr.p4idle1.data4,
                hdr.p4idle1.data5,
                hdr.p4idle1.data6,
                hdr.p4idle2.data0,
                hdr.p4idle2.data1,
                hdr.p4idle2.data2,
                hdr.p4idle2.data3,
                hdr.p4idle2.data4,
                hdr.p4idle2.data5,
                hdr.p4idle2.data6,
                hdr.p4idle3.data0,
                hdr.p4idle3.data1,
                hdr.p4idle3.data2,
                hdr.p4idle3.data3,
                hdr.p4idle3.data4,
                hdr.p4idle3.data5,
                hdr.p4idle3.data6,
                hdr.p4agg.data0,
                hdr.p4agg.data1,
                hdr.p4agg.data2,
                hdr.p4agg.data3,
                hdr.p4agg.data4,
                hdr.p4agg.data5,
                hdr.p4agg.data6,
                hdr.p4agg.data7,
                hdr.p4agg.data8,
                hdr.p4agg.data9,
                hdr.p4agg.data10,
                hdr.p4agg.data11,
                hdr.p4agg.data12,
                hdr.p4agg.data13,
                hdr.p4agg.data14,
                hdr.p4agg.data15,
                hdr.p4agg.data16,
                hdr.p4agg.data17,
                hdr.p4agg.data18,
                hdr.p4agg.data19,
                hdr.p4agg.data20,
                hdr.p4agg.data21,
                hdr.p4agg.data22,
                hdr.p4agg.data23,
                hdr.p4agg.data24
                // hdr.p4agg.data25
            });
            
        }
        pkt.emit(hdr);
    }
}

/*************************************************************************
 ****************  E G R E S S   P R O C E S S I N G   *******************
 *************************************************************************/

    /***********************  H E A D E R S  ************************/

struct my_egress_headers_t {
}

    /********  G L O B A L   E G R E S S   M E T A D A T A  *********/

struct my_egress_metadata_t {
}

    /***********************  P A R S E R  **************************/

parser EgressParser(packet_in        pkt,
    /* User */
    out my_egress_headers_t          hdr,
    out my_egress_metadata_t         meta,
    /* Intrinsic */
    out egress_intrinsic_metadata_t  eg_intr_md)
{
    /* This is a mandatory state, required by Tofino Architecture */
    state start {
        pkt.extract(eg_intr_md);
        transition accept;
    }
}

    /***************** M A T C H - A C T I O N  *********************/

control Egress(
    /* User */
    inout my_egress_headers_t                          hdr,
    inout my_egress_metadata_t                         meta,
    /* Intrinsic */
    in    egress_intrinsic_metadata_t                  eg_intr_md,
    in    egress_intrinsic_metadata_from_parser_t      eg_prsr_md,
    inout egress_intrinsic_metadata_for_deparser_t     eg_dprsr_md,
    inout egress_intrinsic_metadata_for_output_port_t  eg_oport_md)
{
    apply {
    }
}

    /*********************  D E P A R S E R  ************************/

control EgressDeparser(packet_out pkt,
    /* User */
    inout my_egress_headers_t                       hdr,
    in    my_egress_metadata_t                      meta,
    /* Intrinsic */
    in    egress_intrinsic_metadata_for_deparser_t  eg_dprsr_md)
{
    apply {
        pkt.emit(hdr);
    }
}

Pipeline(SwitchIngressParser(),
         SwitchIngress(),
         SwitchIngressDeparser(),
         EgressParser(),
         Egress(),
         EgressDeparser()) pipe;

Switch(pipe) main;