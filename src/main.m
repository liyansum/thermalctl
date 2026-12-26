// ThermalCtl — three-button control for
//   /var/db/com.apple.xpc.launchd/disabled.plist  (com.apple.thermalmonitord)
// Target: iPhone15,2 / iOS 27.0.1 (24A446).  Kernel R/W: Terminus (ANE carrier).

#import "krw.h"
#import "sandbox_token.h"

#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <errno.h>
#import <fcntl.h>
#import <sys/stat.h>
#import <string.h>
#import <unistd.h>

#include "original_plist.h"

extern int64_t sandbox_extension_consume(const char *token);

static NSString *const kPlistPath = @"/var/db/com.apple.xpc.launchd/disabled.plist";
static NSString *const kThermalKey = @"com.apple.thermalmonitord";
static NSString *const kTargetMachine = @"iPhone15,2";
static NSString *const kTargetBuild = @"24A446";

static NSString *SysVal(const char *name)
{
    char buf[128] = {0};
    size_t len = sizeof buf;
    if (sysctlbyname(name, buf, &len, NULL, 0) != 0) return @"?";
    return [NSString stringWithUTF8String:buf] ?: @"?";
}

static NSString *HexSHA(const NSData *data, NSUInteger limit)
{
    // FNV-1a 32-bit, printed as 8 hex digits; enough to compare two snapshots.
    uint32_t h = 2166136261u;
    const uint8_t *p = data.bytes;
    for (NSUInteger i = 0; i < data.length; i++) { h ^= p[i]; h *= 16777619u; }
    (void)limit;
    return [NSString stringWithFormat:@"%08x", h];
}

typedef NS_ENUM(NSInteger, TCState) {
    TCStateUnknown = -1,
    TCStateOriginal = 0,   // parses, no thermal key  -> not disabled
    TCStateDisabled = 1,   // thermal key == true
    TCStateFalse = 2,      // thermal key present but false
};

static NSData *ReferenceData(void)
{
    return [NSData dataWithBytes:kReferencePlist length:kReferencePlistSize];
}

static NSDictionary *ParsePlist(NSData *data, NSPropertyListFormat *fmt)
{
    if (!data.length) return nil;
    NSPropertyListFormat f = 0;
    id pl = [NSPropertyListSerialization propertyListWithData:data
        options:NSPropertyListImmutable format:&f error:NULL];
    if (fmt) *fmt = f;
    return [pl isKindOfClass:NSDictionary.class] ? pl : nil;
}

static NSString *ThermalText(NSDictionary *dict)
{
    id v = dict[kThermalKey];
    if (!v) return @"(absent) -> 未禁用";
    if ([v isKindOfClass:NSNumber.class]) return [v boolValue] ? @"true -> 已禁用" : @"false -> 未禁用";
    return [NSString stringWithFormat:@"%@", v];
}

static NSString *ProcLine(void)
{
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t len = 0;
    errno = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0 || len == 0)
        return [NSString stringWithFormat:@"进程   thermalmonitord 查询失败 errno=%d", errno];
    char *buf = malloc(len);
    if (!buf) return @"进程   thermalmonitord 查询失败";
    int n = -1;
    if (sysctl(mib, 4, buf, &len, NULL, 0) == 0) {
        n = 0;
        struct kinfo_proc *kp = (struct kinfo_proc *)buf;
        size_t cnt = len / sizeof(struct kinfo_proc);
        for (size_t i = 0; i < cnt; i++)
            if (strcmp(kp[i].kp_proc.p_comm, "thermalmonitord") == 0) n++;
    }
    int e = errno;
    free(buf);
    if (n < 0) return [NSString stringWithFormat:@"进程   thermalmonitord 查询失败 errno=%d", e];
    return n ? [NSString stringWithFormat:@"进程   thermalmonitord 运行中 ×%d", n]
             : @"进程   thermalmonitord 未运行 ✓";
}

// ---------------------------------------------------------------------------
// Kernel-side ownership fixup (Terminus krw).
// The stock file is root:wheel 0644.  We are uid 501, so once it is root-owned
// O_RDWR fails; to open it we borrow uid 501 in the in-memory apfs_fsnode for
// the single open() call and put the real owner back before writing.  After a
// write we make it 0644 and chown it to 0:0 through the same fsnode.

static BOOL KrwKRead(uint64_t addr, void *out, size_t size)
{
    return krw_kreadbuf(addr, out, size) == KRWStatusOK;
}

static BOOL KrwCanon(uint64_t p) { return p >= 0xffffff8000000000ULL && p != ~0ULL; }

static uint64_t KrwStrip(uint64_t p)
{
    if ((p & 0xFFFFFF0000000000ULL) == 0xFFFFFF0000000000ULL) return p;
    register uint64_t ra __asm__("x0") = p;
    __asm__(".long 0xdac143e0" : "+r"(ra));          // XPACI X0
    register uint64_t rb __asm__("x0") = p;
    __asm__(".long 0xdac147e0" : "+r"(rb));          // XPACD X0
    if (KrwCanon(ra)) return ra;
    if (KrwCanon(rb)) return rb;
    return ra;
}

static uint64_t KrwReadPtr(uint64_t addr)
{
    uint64_t v = 0;
    if (!KrwKRead(addr, &v, sizeof v)) return 0;
    return KrwStrip(v);
}

static uint64_t KrwSelfProc(void)
{
    KRWProcessLayout layout = {0};
    if (!krw_process_layout(&layout)) return 0;
    uint64_t slide = krw_info().kernelSlide;
    uint64_t proc = KrwReadPtr(layout.allproc + slide);
    if (!KrwCanon(proc)) return 0;
    int32_t self = getpid();
    for (unsigned i = 0; proc && i < 4096; i++) {
        int32_t pid = -1;
        if (!KrwKRead(proc + layout.procPidOffset, &pid, sizeof pid)) break;
        if (pid == self) return proc;
        uint64_t next = KrwReadPtr(proc);
        if (!KrwCanon(next) || next == proc) break;
        proc = next;
    }
    return 0;
}

// fd -> proc->p_fd.fd_ofiles (filedesc is embedded in proc: 0xd0 + 0x28)
//    -> fd_ofiles[fd] -> fp_glob(+0x10) -> fg_data(+0x38) -> vnode
//    -> v_data(+0xe0) -> apfs_fsnode
// offsets match FilzaJailed27's apfs_own.m (proc + off_proc_p_fd + off_filedesc_fd_ofiles).
static uint64_t KrwFsnodeForFd(int fd, NSString **detail)
{
    uint64_t proc = KrwSelfProc();
    if (!proc) { if (detail) *detail = @"self proc not found"; return 0; }
    uint64_t ofiles = KrwReadPtr(proc + 0xd0 + 0x28);
    if (!KrwCanon(ofiles)) { if (detail) *detail = [NSString stringWithFormat:@"fd_ofiles(proc+0xf8)=%#llx 非指针", (unsigned long long)ofiles]; return 0; }
    uint64_t fp = KrwReadPtr(ofiles + 8ULL * (uint64_t)fd);
    if (!KrwCanon(fp)) { if (detail) *detail = @"fileproc 非指针"; return 0; }
    uint64_t fg = KrwReadPtr(fp + 0x10);
    if (!KrwCanon(fg)) { if (detail) *detail = @"fp_glob 非指针"; return 0; }
    uint64_t vnode = KrwReadPtr(fg + 0x38);
    if (!KrwCanon(vnode)) { if (detail) *detail = @"fg_data 非指针"; return 0; }
    uint64_t fsn = KrwReadPtr(vnode + 0xe0);
    if (!KrwCanon(fsn)) { if (detail) *detail = @"v_data 非指针"; return 0; }
    return fsn;
}

#define FSN_UID  0x80u
#define FSN_GID  0x84u
#define FSN_MODE 0x88u

static BOOL FsnodeMatchesStat(int fd, uint64_t fsn, struct stat *stOut)
{
    struct stat st; if (fstat(fd, &st) != 0) return NO;
    if (stOut) *stOut = st;
    uint32_t ku = 0; uint16_t km = 0;
    KrwKRead(fsn + FSN_UID, &ku, 4);
    KrwKRead(fsn + FSN_MODE, &km, 2);
    return ku == (uint32_t)st.st_uid && (km & 07777) == (st.st_mode & 07777) &&
           (km & 0170000) == (st.st_mode & 0170000);
}

static int OpenPlistForWrite(NSString **note)
{
    errno = 0;
    int fd = open(kPlistPath.UTF8String, O_RDWR);
    if (fd >= 0) {
        if (fchmod(fd, 0644) == 0) { if (note) *note = @"direct O_RDWR + fchmod 0644"; }
        else { if (note) *note = [NSString stringWithFormat:@"direct O_RDWR; fchmod errno=%d", errno]; }
        return fd;
    }
    int e1 = errno;
    int rfd = open(kPlistPath.UTF8String, O_RDONLY);
    if (rfd < 0) { if (note) *note = [NSString stringWithFormat:@"open O_RDWR errno=%d / O_RDONLY errno=%d", e1, errno]; return -1; }
    NSString *why = nil;
    uint64_t fsn = KrwFsnodeForFd(rfd, &why);
    if (!fsn) { close(rfd); if (note) *note = [NSString stringWithFormat:@"open O_RDWR errno=%d; %@", e1, why]; return -1; }
    struct stat st;
    if (!FsnodeMatchesStat(rfd, fsn, &st)) { close(rfd); if (note) *note = @"fsnode layout guard 不符"; return -1; }
    uint32_t u = 501, g = 501;
    int w1 = krw_kwritebuf(fsn + FSN_UID, &u, 4);
    int w2 = krw_kwritebuf(fsn + FSN_GID, &g, 4);
    errno = 0;
    fd = open(kPlistPath.UTF8String, O_RDWR);
    int e2 = errno;
    if (fd >= 0) fchmod(fd, 0644);          // still "owned" by 501 in the fsnode
    uint32_t ou = (uint32_t)st.st_uid, og = (uint32_t)st.st_gid;
    krw_kwritebuf(fsn + FSN_UID, &ou, 4);
    krw_kwritebuf(fsn + FSN_GID, &og, 4);
    close(rfd);
    if (note)
        *note = [NSString stringWithFormat:@"open O_RDWR errno=%d → 暂借 fsnode uid=501(%d/%d) 重开 errno=%d，已还回 %u:%u",
            e1, w1, w2, fd < 0 ? e2 : 0, ou, og];
    return fd;
}

static NSString *KrwChownRootFd(int fd)
{
    struct stat st;
    if (fstat(fd, &st) != 0) return @"fstat 失败";
    if (st.st_uid == 0 && st.st_gid == 0) return @"已是 0:0";
    NSString *why = nil;
    uint64_t fsn = KrwFsnodeForFd(fd, &why);
    if (!fsn) return [NSString stringWithFormat:@"fsnode 遍历失败: %@", why];
    if (!FsnodeMatchesStat(fd, fsn, NULL))
        return @"layout guard 不符（fsnode uid/mode 与 stat 不一致，未改）";
    int wr = krw_kwrite64_exact(fsn + FSN_UID, 0);      // uid=0, gid=0 in one qword
    if (wr != KRWStatusOK) return [NSString stringWithFormat:@"kwrite64(fsnode+0x80)=0 失败 %d (%@)", wr, krw_last_error()];
    return @"chown→0:0 ✓";
}

static NSString *WritePlistData(NSData *data)
{
    struct stat sf; memset(&sf, 0, sizeof sf);
    if (stat(kPlistPath.UTF8String, &sf) == 0 && (sf.st_flags & UF_IMMUTABLE))
        chflags(kPlistPath.UTF8String, sf.st_flags & ~UF_IMMUTABLE);

    NSString *note = nil;
    int fd = OpenPlistForWrite(&note);
    if (fd < 0) return [NSString stringWithFormat:@"打开失败: %@", note];

    ssize_t w = pwrite(fd, data.bytes, data.length, 0);
    int werr = errno;
    int te = ftruncate(fd, (off_t)data.length);
    int se = fsync(fd);

    // chown to 0:0 through the fsnode, then dirty the inode once more so the
    // commit that carries the new owner lands on disk.
    NSString *own = KrwChownRootFd(fd);
    int te2 = ftruncate(fd, (off_t)data.length);
    int se2 = fsync(fd);
    close(fd);

    struct stat st; memset(&st, 0, sizeof st);
    int sok = (stat(kPlistPath.UTF8String, &st) == 0);
    NSString *line = [NSString stringWithFormat:
        @"%@ | pwrite=%zd/%lu ftruncate=%d fsync=%d | %@ | post ftruncate=%d fsync=%d | "
        @"after uid=%u gid=%u mode=%o size=%lld flags=0x%x",
        note, w, (unsigned long)data.length, te, se, own, te2, se2,
        sok ? (unsigned)st.st_uid : 999u, sok ? (unsigned)st.st_gid : 999u,
        sok ? (unsigned)(st.st_mode & 07777) : 0u, sok ? (long long)st.st_size : -1,
        sok ? (unsigned)st.st_flags : 0u];
    if (w != (ssize_t)data.length)
        return [NSString stringWithFormat:@"写入不完整 errno=%d: %@", werr, line];
    return line;
}

// Builds the disabled plist from the current bytes.  Preferred route: insert
// two lines in front of the final </dict> so every other byte stays identical.
// Falls back to a full serialization when the key already exists or the file
// is not plain XML.
static NSData *MakeDisabledData(NSData *cur, NSString **how, NSString **errOut)
{
    NSDictionary *dict = ParsePlist(cur, NULL);
    NSString *xml = [[NSString alloc] initWithData:cur encoding:NSUTF8StringEncoding];

    if (dict && dict[kThermalKey] == nil && xml) {
        NSRange r = [xml rangeOfString:@"</dict>" options:NSBackwardsSearch];
        if (r.location != NSNotFound) {
            NSString *ins = [NSString stringWithFormat:@"\t<key>%@</key>\n\t<true/>\n", kThermalKey];
            NSString *out = [xml stringByReplacingCharactersInRange:NSMakeRange(r.location, 0)
                                                         withString:ins];
            NSData *cand = [out dataUsingEncoding:NSUTF8StringEncoding];
            NSDictionary *chk = ParsePlist(cand, NULL);
            if (chk && chk.count == dict.count + 1 && [chk[kThermalKey] boolValue]) {
                if (how) *how = @"插入文本（其余字节原样保留）";
                return cand;
            }
        }
    }
    if (dict) {
        NSMutableDictionary *m = [dict mutableCopy];
        m[kThermalKey] = @YES;
        NSError *e = nil;
        NSPropertyListFormat fmt = 0;
        ParsePlist(cur, &fmt);
        NSData *d = [NSPropertyListSerialization dataWithPropertyList:m format:fmt ?: NSPropertyListXMLFormat_v1_0
                                                               options:0 error:&e];
        if (d) { if (how) *how = @"整份序列化"; return d; }
        if (errOut) *errOut = e.localizedDescription ?: @"serialize failed";
        return nil;
    }
    if (errOut) *errOut = @"当前文件不是可解析的 plist";
    return nil;
}

static NSArray<NSString *> *StateLines(TCState *stateOut)
{
    NSMutableArray<NSString *> *L = [NSMutableArray array];
    NSData *ref = ReferenceData();
    struct stat st; memset(&st, 0, sizeof st);
    errno = 0;
    if (stat(kPlistPath.UTF8String, &st) != 0) {
        [L addObject:[NSString stringWithFormat:@"状态   读取失败 stat errno=%d (%s)", errno, strerror(errno)]];
        if (stateOut) *stateOut = TCStateUnknown;
        return L;
    }
    BOOL permOk = (st.st_uid == 0 && st.st_gid == 0 && (st.st_mode & 07777) == 0644);
    NSString *permNote = permOk ? @"正常 ✓（应为 0:0 0644）" : @"异常 ✗（应为 0:0 0644）";
    NSString *perm = [NSString stringWithFormat:@"uid=%u gid=%u mode=%o %@",
        (unsigned)st.st_uid, (unsigned)st.st_gid, (unsigned)(st.st_mode & 07777), permNote];
    BOOL locked = (st.st_flags & (UF_IMMUTABLE | SF_IMMUTABLE)) != 0;

    errno = 0;
    NSData *cur = [NSData dataWithContentsOfFile:kPlistPath];
    if (!cur) {
        [L addObject:@"状态   无法读取文件内容"];
        [L addObject:[NSString stringWithFormat:@"权限   %@", perm]];
        if (stateOut) *stateOut = TCStateUnknown;
        return L;
    }
    NSPropertyListFormat fmt = 0;
    NSDictionary *dict = ParsePlist(cur, &fmt);
    TCState stt = TCStateUnknown;
    if (dict) {
        if (dict[kThermalKey] == nil) stt = TCStateOriginal;
        else stt = [dict[kThermalKey] boolValue] ? TCStateDisabled : TCStateFalse;
    }
    BOOL same = [cur isEqualToData:ref];

    NSString *verdict;
    if (!dict) verdict = @"解析失败（plist 已损坏）";
    else if (same) verdict = @"初始状态（与原始件字节一致，未修改）";
    else if (stt == TCStateDisabled) verdict = @"已修改：com.apple.thermalmonitord = true（已禁用）";
    else if (stt == TCStateFalse) verdict = @"已修改：com.apple.thermalmonitord = false（未禁用）";
    else verdict = @"已修改：与原始件不同，但没有 thermalmonitord 项";

    [L addObject:[NSString stringWithFormat:@"状态   %@", verdict]];
    [L addObject:[NSString stringWithFormat:@"权限   %@", perm]];
    [L addObject:[NSString stringWithFormat:@"flags  0x%x %@", st.st_flags,
        locked ? @"(uchg/schg 已设)" : @"(无锁定)"]];
    if (stt == TCStateDisabled && !permOk)
        [L addObject:@"提示   已禁用但权限异常 → 再按【禁用启动】会重写同样内容以修权限"];
    [L addObject:ProcLine()];
    [L addObject:[NSString stringWithFormat:@"文件   %@", kPlistPath]];
    if (dict) {
        [L addObject:[NSString stringWithFormat:@"解析   条目=%lu 格式=%s",
            (unsigned long)dict.count,
            fmt == NSPropertyListXMLFormat_v1_0 ? "xml" : (fmt == NSPropertyListBinaryFormat_v1_0 ? "binary" : "?")]];
        [L addObject:[NSString stringWithFormat:@"thermal %@", ThermalText(dict)]];
    } else {
        [L addObject:@"解析   失败（不是合法 plist）"];
    }
    [L addObject:[NSString stringWithFormat:@"原始件 %@（当前 %lu B，原始 %lu B，指纹 %@ / %@）",
        same ? @"字节一致 ✓" : @"字节不一致", (unsigned long)cur.length, (unsigned long)ref.length,
        HexSHA(cur, 0), HexSHA(ref, 0)]];

    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *bak = [docs stringByAppendingPathComponent:@"disabled.plist.orig"];
    NSData *b = [NSData dataWithContentsOfFile:bak];
    if (b) {
        [L addObject:[NSString stringWithFormat:@"备份   Documents/disabled.plist.orig %lu B，与原始件%@",
            (unsigned long)b.length, [b isEqualToData:ref] ? @"一致 ✓" : @"不一致"]];
    } else {
        [L addObject:@"备份   Documents/disabled.plist.orig 不存在"];
    }
    if (stateOut) *stateOut = stt;
    return L;
}

// ---------------------------------------------------------------------------

@interface ThermalCtlViewController : UIViewController
@property(nonatomic) UITextView *output;
@property(nonatomic) UIButton *checkButton;
@property(nonatomic) UIButton *disableButton;
@property(nonatomic) UIButton *restoreButton;
@property(nonatomic) NSMutableArray<NSString *> *pendingLogs;
@property(nonatomic) BOOL logFlushPending;
@property(nonatomic) BOOL running;
@property(nonatomic) BOOL sessionReady;   // krw init + probe done
@property(nonatomic) BOOL tokensReady;    // /var/db sandbox extension consumed
@end

@implementation ThermalCtlViewController

- (NSString *)headerText
{
    return [NSString stringWithFormat:
        @"ThermalCtl  %@ / iOS %@\n目标机型 %@  构建 %@\n文件 %@\n",
        SysVal("hw.machine"), SysVal("kern.osversion"), kTargetMachine, kTargetBuild, kPlistPath];
}

- (UIButton *)makeButton:(NSString *)title action:(SEL)sel
{
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.translatesAutoresizingMaskIntoConstraints = NO;
    b.backgroundColor = UIColor.whiteColor;
    b.tintColor = UIColor.blackColor;
    b.titleLabel.font = [UIFont monospacedSystemFontOfSize:15 weight:UIFontWeightSemibold];
    [b setTitle:title forState:UIControlStateNormal];
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    self.output = [UITextView new];
    self.output.translatesAutoresizingMaskIntoConstraints = NO;
    self.output.backgroundColor = UIColor.blackColor;
    self.output.textColor = UIColor.whiteColor;
    self.output.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    self.output.editable = NO;
    self.output.alwaysBounceVertical = YES;
    self.output.text = [self headerText];
    self.pendingLogs = [NSMutableArray array];

    self.checkButton = [self makeButton:@"检查当前状态" action:@selector(tapCheck)];
    self.disableButton = [self makeButton:@"禁用启动（thermalmonitord）" action:@selector(tapDisable)];
    self.restoreButton = [self makeButton:@"恢复原始 plist" action:@selector(tapRestore)];

    [self.view addSubview:self.output];
    [self.view addSubview:self.checkButton];
    [self.view addSubview:self.disableButton];
    [self.view addSubview:self.restoreButton];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.output.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.output.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [self.output.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],
        [self.output.bottomAnchor constraintEqualToAnchor:self.checkButton.topAnchor],
        [self.checkButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.checkButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.checkButton.bottomAnchor constraintEqualToAnchor:self.disableButton.topAnchor constant:-8],
        [self.checkButton.heightAnchor constraintEqualToConstant:44],
        [self.disableButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.disableButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.disableButton.bottomAnchor constraintEqualToAnchor:self.restoreButton.topAnchor constant:-8],
        [self.disableButton.heightAnchor constraintEqualToConstant:44],
        [self.restoreButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.restoreButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.restoreButton.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-10],
        [self.restoreButton.heightAnchor constraintEqualToConstant:44],
    ]];
}

#pragma mark - logging

- (void)appendNow:(NSString *)line
{
    self.output.text = [self.output.text stringByAppendingFormat:@"%@\n", line];
    if (self.output.text.length > 20000) {
        self.output.text = [self.output.text substringFromIndex:self.output.text.length - 16000];
    }
    [self.output scrollRangeToVisible:NSMakeRange(self.output.text.length, 0)];
}

- (void)flushLogs
{
    if (!self.pendingLogs.count) return;
    [self appendNow:[self.pendingLogs componentsJoinedByString:@"\n"]];
    [self.pendingLogs removeAllObjects];
}

- (void)appendLog:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.pendingLogs addObject:line];
        if (self.logFlushPending) return;
        self.logFlushPending = YES;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 250 * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{
            self.logFlushPending = NO;
            [self flushLogs];
        });
    });
}

- (void)append:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self flushLogs];
        [self appendNow:line];
    });
}

- (void)setBusy:(BOOL)busy
{
    dispatch_async(dispatch_get_main_queue(), ^{
        self.running = busy;
        self.checkButton.enabled = !busy;
        self.disableButton.enabled = !busy;
        self.restoreButton.enabled = !busy;
        if (busy) [self.output scrollRangeToVisible:NSMakeRange(self.output.text.length, 0)];
    });
}

#pragma mark - session

// Must run on the background queue.  Returns NO after logging the failure.
- (BOOL)ensureSession
{
    if (!self.sessionReady) {
        if (!krw_is_ready()) {
            [self appendLog:@"初始化内核读写（Terminus, ANE carrier）..."];
            krw_log_block_t logger = ^(NSString *line) { [self appendLog:line]; };
            int st = krw_init(logger);
            if (st == KRWStatusSlideStaged) {
                [self appendLog:@"KASLR slide 已缓存，继续初始化。"];
                st = krw_init(logger);
            }
            if (st != KRWStatusOK) {
                [self append:[NSString stringWithFormat:@"初始化失败: %@", krw_last_error() ?: @"unknown"]];
                return NO;
            }
            KRWInfo info = krw_info();
            [self appendLog:[NSString stringWithFormat:@"kernel base 0x%llx slide 0x%llx cap 0x%llx",
                info.kernelBase, info.kernelSlide, info.capabilities]];
        }
        [self appendLog:@"内核读写自检 ..."];
        int ps = krw_run_probe();
        if (ps != KRWStatusOK) {
            [self append:[NSString stringWithFormat:@"自检失败: %@", krw_last_error() ?: @"unknown"]];
            return NO;
        }
        [self appendLog:@"自检 PASS ✓"];
        self.sessionReady = YES;
    }
    if (!self.tokensReady) {
        NSArray<NSString *> *paths = @[@"/", @"/private/var", @"/var/db", @"/Library", @"/System/Library"];
        NSString *failure = nil;
        NSDictionary<NSString *, NSString *> *tokens = krw_sandbox_issue_tokens(paths, NULL, &failure);
        if (!tokens.count) {
            [self append:[NSString stringWithFormat:@"sandbox token 获取失败: %@", failure ?: @"unknown"]];
            return NO;
        }
        BOOL dbOk = NO;
        for (NSString *p in paths) {
            NSString *tok = tokens[p];
            if (!tok) continue;
            int64_t h = sandbox_extension_consume(tok.UTF8String);
            [self appendLog:[NSString stringWithFormat:@"sandbox %@ handle=%lld", p, h]];
            if (h >= 0) {
                if ([p isEqualToString:@"/var/db"]) dbOk = YES;
            }
        }
        if (!dbOk) { [self append:@"sandbox /var/db token 消费失败"]; return NO; }
        self.tokensReady = YES;
    }
    return YES;
}

- (void)startOp:(NSString *)title body:(void (^)(void))body
{
    if (self.running) return;
    [self setBusy:YES];
    self.output.text = [self headerText];
    [self append:[NSString stringWithFormat:@"\n==== %@ ====", title]];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        if ([self ensureSession]) body();
        [self setBusy:NO];
    });
}

#pragma mark - actions

- (void)tapCheck
{
    [self startOp:@"检查当前状态" body:^{
        TCState st = TCStateUnknown;
        NSArray<NSString *> *lines = StateLines(&st);
        [self append:@"\n== 当前状态 =="];
        for (NSString *l in lines) [self append:l];
    }];
}

- (void)tapDisable
{
    [self startOp:@"禁用启动" body:^{
        // 1) check current state first
        TCState st = TCStateUnknown;
        NSArray<NSString *> *before = StateLines(&st);
        [self append:@"\n== 1/3 当前状态 =="];
        for (NSString *l in before) [self append:l];
        if (st == TCStateUnknown) { [self append:@"状态未知，放弃修改。"]; return; }
        if (st == TCStateDisabled) {
            [self append:@"\n已是禁用状态。"];
            struct stat s2; memset(&s2, 0, sizeof s2);
            BOOL okp = (stat(kPlistPath.UTF8String, &s2) == 0 &&
                        s2.st_uid == 0 && s2.st_gid == 0 && (s2.st_mode & 07777) == 0644);
            if (okp) { [self append:@"权限已正常（0:0 0644），无需修改。"]; return; }
            [self append:@"权限异常 → 用当前内容重写一次来修权限（fchmod 0644 + chown 0:0）。"];
            NSData *cur2 = [NSData dataWithContentsOfFile:kPlistPath];
            if (!cur2) { [self append:@"读取当前文件失败。"]; return; }
            NSString *w2 = WritePlistData(cur2);
            [self append:[NSString stringWithFormat:@"写入结果: %@", w2]];
            if ([w2 hasPrefix:@"打开失败"] || [w2 hasPrefix:@"写入不完整"]) { [self append:@"写入失败。"]; return; }
            [self append:@"\n== 3/3 验证 =="];
            TCState st2 = TCStateUnknown;
            for (NSString *l in StateLines(&st2)) [self append:l];
            return;
        }

        // 2) build + backup + write
        [self append:@"\n== 2/3 写入 =="];
        errno = 0;
        NSData *cur = [NSData dataWithContentsOfFile:kPlistPath];
        if (!cur) { [self append:[NSString stringWithFormat:@"读取失败 errno=%d", errno]]; return; }
        NSDictionary *d0 = ParsePlist(cur, NULL);
        if (!d0) { [self append:@"当前文件无法解析，放弃。"]; return; }

        NSString *how = nil, *err = nil;
        NSData *next = MakeDisabledData(cur, &how, &err);
        if (!next) { [self append:[NSString stringWithFormat:@"构造失败: %@", err ?: @"?"]]; return; }
        [self append:[NSString stringWithFormat:@"构造方式: %@（%lu B -> %lu B）",
            how, (unsigned long)cur.length, (unsigned long)next.length]];

        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *bak = [docs stringByAppendingPathComponent:@"disabled.plist.orig"];
        if (![[NSFileManager defaultManager] fileExistsAtPath:bak]) {
            BOOL ok = [cur writeToFile:bak atomically:YES];
            [self append:[NSString stringWithFormat:@"备份原文件 -> Documents/disabled.plist.orig ok=%d", ok]];
            if (!ok) { [self append:@"备份失败，放弃修改。"]; return; }
        }
        NSString *beforeCopy = [docs stringByAppendingPathComponent:@"disabled.plist.before"];
        [cur writeToFile:beforeCopy atomically:YES];

        NSString *w = WritePlistData(next);
        [self append:[NSString stringWithFormat:@"写入结果: %@", w]];
        if ([w hasPrefix:@"打开失败"] || [w hasPrefix:@"写入不完整"]) { [self append:@"写入失败。"]; return; }

        // 3) verify by re-reading
        [self append:@"\n== 3/3 验证 =="];
        TCState st2 = TCStateUnknown;
        for (NSString *l in StateLines(&st2)) [self append:l];
        NSData *now = [NSData dataWithContentsOfFile:kPlistPath];
        NSString *after = [docs stringByAppendingPathComponent:@"disabled.plist.after"];
        BOOL aok = now ? [now writeToFile:after atomically:YES] : NO;
        [self append:[NSString stringWithFormat:@"导出修改后文件 -> Documents/disabled.plist.after ok=%d（%lu B，指纹 %@）",
            aok, (unsigned long)now.length, HexSHA(now, 0)]];
        if (st2 == TCStateDisabled) [self append:@"\n结果: 已禁用 ✓  重启后生效。"];
        else [self append:@"\n结果: 写入后仍未处于禁用状态，请检查。"];
    }];
}

- (void)tapRestore
{
    [self startOp:@"恢复原始 plist" body:^{
        // 1) check current state first
        TCState st = TCStateUnknown;
        NSArray<NSString *> *before = StateLines(&st);
        [self append:@"\n== 1/3 当前状态 =="];
        for (NSString *l in before) [self append:l];
        if (st == TCStateUnknown) { [self append:@"状态未知，放弃修改。"]; return; }

        NSData *cur = [NSData dataWithContentsOfFile:kPlistPath];
        NSData *ref = ReferenceData();
        if (cur && [cur isEqualToData:ref]) { [self append:@"\n已是原始状态（与原始件字节一致），无需恢复。"]; return; }

        // 2) write the bundled original bytes back
        [self append:@"\n== 2/3 写回原始字节 =="];
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (cur) [cur writeToFile:[docs stringByAppendingPathComponent:@"disabled.plist.before"] atomically:YES];
        NSDictionary *refDict = ParsePlist(ref, NULL);
        if (!refDict || refDict[kThermalKey] != nil) {
            [self append:@"随包原始件校验失败，放弃。"]; return;
        }
        NSString *w = WritePlistData(ref);
        [self append:[NSString stringWithFormat:@"写入结果: %@", w]];
        if ([w hasPrefix:@"打开失败"] || [w hasPrefix:@"写入不完整"]) { [self append:@"写入失败。"]; return; }

        // 3) verify
        [self append:@"\n== 3/3 验证 =="];
        TCState st2 = TCStateUnknown;
        for (NSString *l in StateLines(&st2)) [self append:l];
        NSData *now = [NSData dataWithContentsOfFile:kPlistPath];
        BOOL byteSame = now && [now isEqualToData:ref];
        NSString *after = [docs stringByAppendingPathComponent:@"disabled.plist.after"];
        BOOL aok = now ? [now writeToFile:after atomically:YES] : NO;
        [self append:[NSString stringWithFormat:@"恢复后与原始件字节一致: %@", byteSame ? @"YES ✓" : @"NO"]];
        [self append:[NSString stringWithFormat:@"导出当前文件 -> Documents/disabled.plist.after ok=%d（%lu B，指纹 %@）",
            aok, (unsigned long)now.length, HexSHA(now, 0)]];
        if (st2 == TCStateOriginal && byteSame)
            [self append:@"\n结果: 已恢复原始状态 ✓  重启后生效。"];
        else
            [self append:@"\n结果: 恢复后状态不符，请检查。"];
    }];
}
@end

@interface ThermalCtlSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic) UIWindow *window;
@end

@implementation ThermalCtlSceneDelegate

- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)options
{
    (void)session;
    (void)options;
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [ThermalCtlViewController new];
    [self.window makeKeyAndVisible];
}

@end

@interface ThermalCtlAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation ThermalCtlAppDelegate

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)options
{
    (void)options;
    application.idleTimerDisabled = YES;
    return YES;
}

@end

int main(int argc, char *argv[])
{
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil,
            NSStringFromClass(ThermalCtlAppDelegate.class));
    }
}
