// Geometry-only, read-only bounds on S10 length from a quantized polyline.
// See CURVE-QUANTIZATION.uk.md. No OEM or author bytes are written.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <limits>
#include <vector>

struct XY { std::int32_t x, y; };
struct Bounds {
    std::uint32_t predicted, lo_ind, hi_ind, lo_joint, hi_joint;
};

namespace {
struct Frame {
    double dx, dy, cosine, east, gx, gy, length;
};
constexpr double rad = 3.141592653589793238462643383279502884/18000000.0;
constexpr double unit = 3937.0/1200.0;
constexpr double a_m = 6378137.0;
constexpr double b_m = 6356752.3;
constexpr double A = a_m*rad*unit, B = b_m*rad*unit;

std::uint32_t quant(double value) {
    return static_cast<std::uint32_t>(std::floor(std::max(0.0, value)+0.5));
}

void solve_bounds(const std::vector<Frame>& f, double total, double r, Bounds& out) {
    // Independent chords and joint-vertex convexity, evaluated in a fixed
    // angular-midpoint projection per chord. Then enlarge by the proven
    // Lipschitz angular-midpoint allowance to include moving each midpoint.
    std::array<double,4> old{}, next{};
    const std::array<double,4> xx={-r,-r,r,r}, yy={-r,r,-r,r};
    double projection_slack=0, support_radius=0;
    std::uint64_t ilo=0, ihi=0;
    double gx=0,gy=0;
    for (const auto& q: f) {
        double wx=std::abs(q.dx), wy=std::abs(q.dy);
        // Floor integer midpoint may differ by < 1 tick, in addition to r.
        double latitude_slack = (r+1.0)*rad;
        double extra = A*latitude_slack*(wx+2*r);
        projection_slack += extra;
        double eps = 1e-7 + 1e-12*q.length;
        ilo += quant(std::hypot(q.east*std::max(0.0,wx-2*r), B*std::max(0.0,wy-2*r)) - extra - eps);
        ihi += quant(std::hypot(q.east*(wx+2*r), B*(wy+2*r)) + extra + eps);

        support_radius += r*(std::abs(gx-q.gx)+std::abs(gy-q.gy));
        gx=q.gx; gy=q.gy;

        for (int j=0;j<4;j++) {
            next[j]=-std::numeric_limits<double>::infinity();
            for (int i=0;i<4;i++) {
                auto dist=std::hypot(q.east*(q.dx+xx[j]-xx[i]),
                                     B*(q.dy+yy[j]-yy[i]));
                next[j]=std::max(next[j],old[i]+dist);
            }
        }
        old=next;
    }
    support_radius += r*(std::abs(gx)+std::abs(gy));
    double upper=*std::max_element(old.begin(),old.end());
    const double eps=1e-7*(f.size()+1)+1e-12*(std::abs(upper)+std::abs(total));
    const double half=f.size()/2.0;
    const double real_lo=std::max(0.0,total - support_radius - projection_slack - half - eps);
    const double real_hi=upper + projection_slack + half + eps;
    out.lo_ind=static_cast<std::uint32_t>(ilo);
    out.hi_ind=static_cast<std::uint32_t>(ihi);
    out.lo_joint=std::max(out.lo_ind,static_cast<std::uint32_t>(std::ceil(real_lo)));
    out.hi_joint=std::min(out.hi_ind,static_cast<std::uint32_t>(std::floor(real_hi)));
}
}

extern "C" int curve_bounds(std::uint32_t n, const XY* p,
                            const std::uint32_t* off, const std::uint32_t* stock,
                            Bounds* a, Bounds* b, int all_bounds) {
    std::vector<Frame> f;
    for (std::uint32_t i=0;i<n;i++) {
        std::uint32_t begin=off[i],end=off[i+1];
        if (end-begin<3 || end-begin>16385) return -1;
        f.clear();
        double total=0;
        std::uint64_t s=0;
        for (auto z=begin; z+1<end; z++) {
            const auto u=p[z], v=p[z+1];
            if (u.y<0 || v.y<0 || u.y>9000000 || v.y>9000000 ||
                std::llabs(std::int64_t(u.x)-v.x)>18000000) return -2;
            const auto mid=(std::int64_t(u.y)+v.y)/2;
            double c=std::cos(mid*rad);
            double dx=double(v.x)-u.x, dy=double(v.y)-u.y;
            double l=std::hypot(dx*c*a_m,dy*b_m)*rad*unit;
            double east=A*c;
            Frame q{dx,dy,c,east,l?east*east*dx/l:0.0,l?B*B*dy/l:0.0,l};
            f.push_back(q);
            total+=l;
            s+=quant(l);
        }
        if (s>=1ULL<<32) return -3;
        a[i].predicted=b[i].predicted=static_cast<std::uint32_t>(s);
        if (!all_bounds && s==stock[i]) continue;
        solve_bounds(f,total,0.5,a[i]);
        solve_bounds(f,total,1.0,b[i]);
        if (a[i].lo_joint>s || a[i].hi_joint<s ||
            b[i].lo_joint>s || b[i].hi_joint<s ||
            b[i].lo_joint>a[i].lo_joint || b[i].hi_joint<a[i].hi_joint) return -4;
    }
    return 0;
}

