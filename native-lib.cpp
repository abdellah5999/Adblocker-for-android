#include <jni.h>
#include <cstdint>
#include <cstring>
#include <cctype>
#include <string>
#include <vector>
#include <unordered_set>

// قائمة النطاقات المحظورة (تُحجب مع كل نطاقاتها الفرعية)
static const std::unordered_set<std::string> kBlocked = {
    "doubleclick.net", "googleadservices.com", "googlesyndication.com",
    "adservice.google.com", "pagead2.googlesyndication.com",
    "google-analytics.com", "googletagmanager.com", "googletagservices.com",
    "adsystem.com", "adnxs.com", "adcolony.com", "applovin.com",
    "unityads.unity3d.com", "ads.unity3d.com", "unity3d.com.ads",
    "admob.com", "mopub.com", "inmobi.com", "vungle.com", "chartboost.com",
    "ironsrc.com", "supersonicads.com", "startappservice.com", "startapp.com",
    "tapjoy.com", "flurry.com", "smaato.net", "criteo.com", "criteo.net",
    "taboola.com", "outbrain.com", "revcontent.com", "moatads.com",
    "adform.net", "rubiconproject.com", "pubmatic.com", "openx.net",
    "amazon-adsystem.com", "facebook.net.ads", "an.facebook.com",
    "ads.yahoo.com", "advertising.com", "scorecardresearch.com",
    "quantserve.com", "adjust.com", "appsflyer.com", "branch.io",
    "ads.twitter.com", "ads.tiktok.com", "analytics.tiktok.com",
    "popads.net", "propellerads.com", "exoclick.com", "juicyads.com"
};

static uint16_t checksum(const uint8_t* b, int n) {
    uint32_t s = 0;
    for (int i = 0; i + 1 < n; i += 2) s += (uint32_t(b[i]) << 8) | b[i + 1];
    if (n & 1) s += uint32_t(b[n - 1]) << 8;
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return uint16_t(~s);
}

// يتحقق أن الحزمة IPv4/UDP إلى المنفذ 53 ويعيد مكان بداية DNS
static bool parseUdpDns(const uint8_t* p, int len, int& ihl, int& dns) {
    if (len < 28) return false;
    if ((p[0] >> 4) != 4) return false;
    ihl = (p[0] & 0x0F) * 4;
    if (ihl < 20 || len < ihl + 8 + 12) return false;
    if (p[9] != 17) return false;
    int dport = (p[ihl + 2] << 8) | p[ihl + 3];
    if (dport != 53) return false;
    dns = ihl + 8;
    return true;
}

// يقرأ اسم النطاق من قسم السؤال، ويعيد نهاية قسم السؤال
static bool readQuestion(const uint8_t* d, int len, std::string& name, int& qend) {
    if (d[2] & 0x80) return false;               // ليس استعلاماً
    if (((d[4] << 8) | d[5]) < 1) return false;  // لا يوجد سؤال
    int i = 12;
    name.clear();
    while (true) {
        if (i >= len) return false;
        int l = d[i];
        if (l == 0) { i++; break; }
        if (l & 0xC0) return false;
        i++;
        if (i + l > len) return false;
        if (!name.empty()) name += '.';
        for (int k = 0; k < l; k++) name += char(tolower(d[i + k]));
        i += l;
    }
    if (i + 4 > len) return false;
    qend = i + 4;
    return true;
}

static bool domainBlocked(const std::string& name) {
    size_t pos = 0;
    while (true) {
        if (kBlocked.count(name.substr(pos))) return true;
        size_t dot = name.find('.', pos);
        if (dot == std::string::npos) return false;
        pos = dot + 1;
    }
}

static void swapAddrs(uint8_t* p, int ihl) {
    for (int i = 0; i < 4; i++) std::swap(p[12 + i], p[16 + i]);
    for (int i = 0; i < 2; i++) std::swap(p[ihl + i], p[ihl + 2 + i]);
}

static void finalizePacket(std::vector<uint8_t>& p, int ihl) {
    int total = int(p.size());
    p[2] = total >> 8; p[3] = total & 0xFF;
    p[6] = 0x40; p[7] = 0;     // DF
    p[8] = 64;                 // TTL
    p[10] = p[11] = 0;
    uint16_t c = checksum(p.data(), ihl);
    p[10] = c >> 8; p[11] = c & 0xFF;
    int ulen = total - ihl;
    p[ihl + 4] = ulen >> 8; p[ihl + 5] = ulen & 0xFF;
    p[ihl + 6] = p[ihl + 7] = 0;  // UDP checksum اختياري في IPv4
}

static std::vector<uint8_t> getBytes(JNIEnv* env, jbyteArray a, int len) {
    std::vector<uint8_t> v(len);
    env->GetByteArrayRegion(a, 0, len, reinterpret_cast<jbyte*>(v.data()));
    return v;
}

static jbyteArray toJava(JNIEnv* env, const std::vector<uint8_t>& v) {
    jbyteArray r = env->NewByteArray(jsize(v.size()));
    env->SetByteArrayRegion(r, 0, jsize(v.size()), reinterpret_cast<const jbyte*>(v.data()));
    return r;
}

extern "C" {

JNIEXPORT jint JNICALL
Java_com_example_adblock_Native_dnsOffset(JNIEnv* env, jobject, jbyteArray pkt, jint len) {
    auto p = getBytes(env, pkt, len);
    int ihl, dns;
    return parseUdpDns(p.data(), len, ihl, dns) ? dns : -1;
}

JNIEXPORT jboolean JNICALL
Java_com_example_adblock_Native_isBlocked(JNIEnv* env, jobject, jbyteArray pkt, jint len) {
    auto p = getBytes(env, pkt, len);
    int ihl, dns, qend;
    if (!parseUdpDns(p.data(), len, ihl, dns)) return JNI_FALSE;
    std::string name;
    if (!readQuestion(p.data() + dns, len - dns, name, qend)) return JNI_FALSE;
    return domainBlocked(name) ? JNI_TRUE : JNI_FALSE;
}

// يبني ردّ NXDOMAIN على الاستعلام المحظور
JNIEXPORT jbyteArray JNICALL
Java_com_example_adblock_Native_buildBlocked(JNIEnv* env, jobject, jbyteArray pkt, jint len) {
    auto p = getBytes(env, pkt, len);
    int ihl, dns, qend;
    if (!parseUdpDns(p.data(), len, ihl, dns)) return nullptr;
    std::string name;
    if (!readQuestion(p.data() + dns, len - dns, name, qend)) return nullptr;
    std::vector<uint8_t> r(p.begin(), p.begin() + dns + qend);
    swapAddrs(r.data(), ihl);
    uint8_t* d = r.data() + dns;
    d[2] = uint8_t(0x80 | (d[2] & 0x01));  // QR=1 مع الاحتفاظ بـ RD
    d[3] = 0x83;                           // RA=1, RCODE=3 (NXDOMAIN)
    d[4] = 0; d[5] = 1;
    for (int i = 6; i < 12; i++) d[i] = 0;
    finalizePacket(r, ihl);
    return toJava(env, r);
}

// يغلّف ردّ خادم DNS الحقيقي داخل حزمة IP/UDP موجّهة للتطبيق
JNIEXPORT jbyteArray JNICALL
Java_com_example_adblock_Native_wrapReply(JNIEnv* env, jobject, jbyteArray pkt, jint len,
                                          jbyteArray dnsResp, jint dnsLen) {
    auto p = getBytes(env, pkt, len);
    int ihl, dns;
    if (!parseUdpDns(p.data(), len, ihl, dns)) return nullptr;
    auto resp = getBytes(env, dnsResp, dnsLen);
    std::vector<uint8_t> r(p.begin(), p.begin() + dns);
    r.insert(r.end(), resp.begin(), resp.end());
    swapAddrs(r.data(), ihl);
    finalizePacket(r, ihl);
    return toJava(env, r);
}

}  // extern "C"
