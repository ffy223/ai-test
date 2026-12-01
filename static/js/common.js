// 公共工具：导航高亮、fetch封装、toast
(function () {
    // 1. 导航高亮
    const path = window.location.pathname.replace(/\/$/, '') || '/';
    document.querySelectorAll('.sidebar a[data-route]').forEach(a => {
        const r = a.getAttribute('data-route').replace(/\/$/, '') || '/';
        if (r === path) a.classList.add('active');
    });

    // 2. Toast（纯JS实现，不依赖Bootstrap CDN）
    window.toast = function (msg, type = 'info') {
        const colorMap = { info: '#0d6efd', success: '#198754', danger: '#dc3545', warning: '#ffc107' };
        let wrap = document.getElementById('toast-container');
        if (!wrap) {
            wrap = document.createElement('div');
            wrap.id = 'toast-container';
            wrap.style.cssText = 'position:fixed;top:16px;right:16px;z-index:10000;display:flex;flex-direction:column;gap:8px;';
            document.body.appendChild(wrap);
        }
        const el = document.createElement('div');
        const bg = colorMap[type] || colorMap.info;
        el.style.cssText = 'background:' + bg + ';color:#fff;padding:10px 16px;border-radius:6px;box-shadow:0 4px 12px rgba(0,0,0,0.2);font-size:14px;min-width:200px;opacity:0;transition:opacity 0.3s;';
        el.textContent = msg;
        wrap.appendChild(el);
        requestAnimationFrame(() => { el.style.opacity = '1'; });
        setTimeout(() => {
            el.style.opacity = '0';
            setTimeout(() => el.remove(), 300);
        }, 2500);
    };

    // 2.5 CSRF：所有非 GET 请求自动携带会话内 token（覆盖模板里的原生 fetch 调用）
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    window.CSRF_TOKEN = csrfMeta ? csrfMeta.content : '';
    const _origFetch = window.fetch.bind(window);
    window.fetch = function (input, init) {
        init = init || {};
        const method = String(init.method || 'GET').toUpperCase();
        if (window.CSRF_TOKEN && method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
            const headers = new Headers(init.headers || {});
            if (!headers.has('X-CSRF-Token')) headers.set('X-CSRF-Token', window.CSRF_TOKEN);
            init = Object.assign({}, init, { headers: headers });
        }
        return _origFetch(input, init);
    };

    // 3. fetch 封装（自动解包 {code, data, msg} 格式）
    window.api = async function (url, options = {}) {
        const opts = Object.assign({ headers: {}, credentials: 'same-origin' }, options);
        if (opts.body && typeof opts.body === 'object' && !(opts.body instanceof FormData)) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(opts.body);
        }
        try {
            const resp = await fetch(url, opts);
            // 302 跳转到登录页（未登录）
            if (resp.redirected && resp.url.includes('/login')) {
                window.location.href = '/login';
                throw new Error('未登录');
            }
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok) {
                const msg = data.msg || data.error || `请求失败 ${resp.status}`;
                window.toast(msg, 'danger');
                throw new Error(msg);
            }
            // 统一解包 {code, data, msg}：code=0 返回 data，否则报错
            if (data && typeof data === 'object' && 'code' in data) {
                if (data.code !== 0) {
                    const msg = data.msg || '操作失败';
                    window.toast(msg, 'danger');
                    throw new Error(msg);
                }
                return data.data !== undefined ? data.data : data;
            }
            return data;
        } catch (e) {
            if (e.message && !e.message.includes('请求失败') && e.message !== '未登录') {
                window.toast('网络异常：' + e.message, 'danger');
            }
            throw e;
        }
    };

    // 4. 风险等级 badge
    window.riskBadge = function (level) {
        const map = {
            'high': ['badge-risk-high', '高危'],
            'medium': ['badge-risk-medium', '中危'],
            'low': ['badge-risk-low', '低危'],
            'none': ['badge-risk-none', '无风险'],
            '高': ['badge-risk-high', '高危'],
            '中': ['badge-risk-medium', '中危'],
            '低': ['badge-risk-low', '低危'],
        };
        const item = map[level] || map['none'];
        return `<span class="badge ${item[0]}">${item[1]}</span>`;
    };

    // 5. 格式化时间
    window.fmtTime = function (s) {
        if (!s) return '-';
        return String(s).replace('T', ' ').slice(0, 19);
    };

    // 6. 湖南省三级地区数据（默认）
    window.HN_REGIONS = {
        '湖南省': {
            '长沙市': ['芙蓉区', '天心区', '岳麓区', '开福区', '雨花区', '望城区', '长沙县', '浏阳市', '宁乡市'],
            '株洲市': ['荷塘区', '芦淞区', '石峰区', '天元区', '渌口区', '攸县', '茶陵县', '炎陵县', '醴陵市'],
            '湘潭市': ['雨湖区', '岳塘区', '湘潭县', '湘乡市', '韶山市'],
            '衡阳市': ['珠晖区', '雁峰区', '石鼓区', '蒸湘区', '南岳区', '衡阳县', '衡南县', '衡山县', '衡东县', '祁东县', '耒阳市', '常宁市'],
            '邵阳市': ['双清区', '大祥区', '北塔区', '邵东市', '新邵县', '邵阳县', '隆回县', '洞口县', '绥宁县', '新宁县', '城步苗族自治县', '武冈市'],
            '岳阳市': ['岳阳楼区', '云溪区', '君山区', '岳阳县', '华容县', '湘阴县', '平江县', '汨罗市', '临湘市'],
            '常德市': ['武陵区', '鼎城区', '安乡县', '汉寿县', '澧县', '临澧县', '桃源县', '石门县', '津市市'],
            '张家界市': ['永定区', '武陵源区', '慈利县', '桑植县'],
            '益阳市': ['资阳区', '赫山区', '南县', '桃江县', '安化县', '沅江市'],
            '郴州市': ['北湖区', '苏仙区', '桂阳县', '宜章县', '永兴县', '嘉禾县', '临武县', '汝城县', '桂东县', '安仁县', '资兴市'],
            '永州市': ['零陵区', '冷水滩区', '祁阳市', '东安县', '双牌县', '道县', '江永县', '宁远县', '蓝山县', '新田县', '江华瑶族自治县'],
            '怀化市': ['鹤城区', '中方县', '沅陵县', '辰溪县', '溆浦县', '会同县', '麻阳苗族自治县', '新晃侗族自治县', '芷江侗族自治县', '靖州苗族侗族自治县', '通道侗族自治县', '洪江市'],
            '娄底市': ['娄星区', '双峰县', '新化县', '冷水江市', '涟源市'],
            '湘西土家族苗族自治州': ['吉首市', '泸溪县', '凤凰县', '花垣县', '保靖县', '古丈县', '永顺县', '龙山县'],
        }
    };
})();

// 全局弹窗（所有页面共用）
function openModal(title, html, width) {
    let ov = document.getElementById('global-overlay');
    if (!ov) {
        ov = document.createElement('div');
        ov.id = 'global-overlay';
        ov.style.cssText = 'display:none;position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.5);z-index:9999;overflow:auto;';
        ov.addEventListener('click', function(e) { if (e.target === ov) closeModal(); });
        document.body.appendChild(ov);
    }
    const w = width || 800;
    ov.innerHTML = `
        <div style="background:#fff;margin:30px auto;max-width:${w}px;border-radius:8px;box-shadow:0 10px 40px rgba(0,0,0,0.3);">
            <div style="padding:14px 20px;border-bottom:1px solid #eee;display:flex;justify-content:space-between;align-items:center;">
                <h5 style="margin:0;">${title}</h5>
                <button type="button" class="btn btn-sm btn-outline-secondary" onclick="closeModal()">关闭</button>
            </div>
            <div>${html}</div>
        </div>`;
    ov.style.display = 'block';
}
function closeModal() {
    const ov = document.getElementById('global-overlay');
    if (ov) ov.style.display = 'none';
}
