// 商户护航系统后端接口（优化版）
const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

// 模拟数据库 - 优化数据结构以匹配前端
const authDB = {
    merchants: {
        // 示例商户数据，匹配前端商户ID格式
        'MCN-8812': {
            name: '',
            phone: '',
            channels: [],
            apiKey: '',
            status: 'inactive',
            secretKey: 'secret_' + crypto.randomBytes(16).toString('hex'),
            validUntil: null,
            createdAt: new Date()
        }
    },
    tokens: {},
    sessions: {}
};

// 简化授权验证中间件
function verifyAuth(req, res, next) {
    const token = req.headers['authorization']?.replace('Bearer ', '');
    
    if (!token) {
        return res.status(401).json({ 
            success: false, 
            message: '缺少访问令牌' 
        });
    }

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET || 'star_auth_secret');
        
        // 验证令牌是否在数据库中
        if (!authDB.tokens[token] || authDB.tokens[token].revoked) {
            return res.status(401).json({ 
                success: false, 
                message: '令牌已失效' 
            });
        }
        
        req.auth = decoded;
        next();
    } catch (err) {
        return res.status(401).json({ 
            success: false, 
            message: '无效的访问令牌' 
        });
    }
}

// 商户注册与绑定接口 - 简化流程
router.post('/merchant/register', express.json(), (req, res) => {
    const { merchantName, phone, channels, merchantId = 'MCN-' + Date.now().toString().slice(-6) } = req.body;
    
    // 参数验证
    if (!merchantName || !phone || !channels || channels.length === 0) {
        return res.status(400).json({
            success: false,
            message: '请提供完整的商户信息'
        });
    }
    
    // 手机号格式验证
    const phoneRegex = /^1[3-9]\d{9}$/;
    if (!phoneRegex.test(phone)) {
        return res.status(400).json({
            success: false,
            message: '手机号格式不正确'
        });
    }
    
    // 检查商户是否已存在
    if (authDB.merchants[merchantId]) {
        return res.status(409).json({
            success: false,
            message: '商户ID已存在，请使用其他ID'
        });
    }
    
    // 生成商户数据
    const apiKey = crypto.randomBytes(48).toString('hex');
    const secretKey = 'secret_' + crypto.randomBytes(16).toString('hex');
    const validUntil = new Date();
    validUntil.setFullYear(validUntil.getFullYear() + 1); // 默认一年有效期
    
    // 创建商户记录
    authDB.merchants[merchantId] = {
        name: merchantName,
        phone,
        channels,
        apiKey,
        secretKey,
        status: 'active',
        validUntil: validUntil.toISOString(),
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
    };
    
    // 生成访问令牌
    const token = jwt.sign(
        { 
            merchantId,
            name: merchantName,
            exp: Math.floor(validUntil.getTime() / 1000)
        },
        process.env.JWT_SECRET || 'star_auth_secret'
    );
    
    // 存储令牌
    authDB.tokens[token] = {
        merchantId,
        expiresAt: validUntil,
        revoked: false
    };
    
    res.json({
        success: true,
        message: '商户注册成功',
        data: {
            merchantId,
            merchantName,
            channels,
            apiKey,
            token,
            validUntil: validUntil.toISOString()
        }
    });
});

// 商户登录接口 - 简化登录流程
router.post('/merchant/login', express.json(), (req, res) => {
    const { merchantId, phone } = req.body;
    
    if (!merchantId || !phone) {
        return res.status(400).json({
            success: false,
            message: '请提供商户ID和手机号'
        });
    }
    
    const merchant = authDB.merchants[merchantId];
    
    if (!merchant) {
        return res.status(404).json({
            success: false,
            message: '商户不存在'
        });
    }
    
    if (merchant.phone !== phone) {
        return res.status(401).json({
            success: false,
            message: '手机号不匹配'
        });
    }
    
    // 检查商户状态
    if (merchant.status !== 'active') {
        return res.status(403).json({
            success: false,
            message: '商户状态异常，请联系管理员'
        });
    }
    
    // 生成新的访问令牌
    const validUntil = new Date(merchant.validUntil);
    const token = jwt.sign(
        { 
            merchantId,
            name: merchant.name,
            exp: Math.floor(validUntil.getTime() / 1000)
        },
        process.env.JWT_SECRET || 'star_auth_secret'
    );
    
    // 存储令牌
    authDB.tokens[token] = {
        merchantId,
        expiresAt: validUntil,
        revoked: false
    };
    
    res.json({
        success: true,
        message: '登录成功',
        data: {
            merchantId,
            merchantName: merchant.name,
            channels: merchant.channels,
            apiKey: merchant.apiKey,
            token,
            validUntil: merchant.validUntil
        }
    });
});

// 获取商户信息接口 - 优化返回数据
router.get('/merchant/info', verifyAuth, (req, res) => {
    const merchantId = req.auth.merchantId;
    const merchant = authDB.merchants[merchantId];
    
    if (!merchant) {
        return res.status(404).json({
            success: false,
            message: '商户信息不存在'
        });
    }
    
    res.json({
        success: true,
        data: {
            merchantId,
            name: merchant.name,
            phone: merchant.phone,
            channels: merchant.channels,
            apiKey: merchant.apiKey,
            status: merchant.status,
            validUntil: merchant.validUntil,
            createdAt: merchant.createdAt
        }
    });
});

// 更新商户通道接口
router.put('/merchant/channels', verifyAuth, express.json(), (req, res) => {
    const merchantId = req.auth.merchantId;
    const { channels, action = 'replace' } = req.body;
    
    if (!channels || !Array.isArray(channels)) {
        return res.status(400).json({
            success: false,
            message: '请提供有效的通道列表'
        });
    }
    
    const merchant = authDB.merchants[merchantId];
    
    if (!merchant) {
        return res.status(404).json({
            success: false,
            message: '商户不存在'
        });
    }
    
    // 根据操作类型更新通道
    if (action === 'replace') {
        merchant.channels = channels;
    } else if (action === 'add') {
        // 去重添加
        channels.forEach(channel => {
            if (!merchant.channels.includes(channel)) {
                merchant.channels.push(channel);
            }
        });
    } else if (action === 'remove') {
        merchant.channels = merchant.channels.filter(channel => !channels.includes(channel));
    }
    
    merchant.updatedAt = new Date().toISOString();
    
    res.json({
        success: true,
        message: '通道更新成功',
        data: {
            channels: merchant.channels
        }
    });
});

// 刷新API密钥接口
router.post('/merchant/refresh-key', verifyAuth, (req, res) => {
    const merchantId = req.auth.merchantId;
    const merchant = authDB.merchants[merchantId];
    
    if (!merchant) {
        return res.status(404).json({
            success: false,
            message: '商户不存在'
        });
    }
    
    // 生成新的API密钥
    const newApiKey = crypto.randomBytes(48).toString('hex');
    merchant.apiKey = newApiKey;
    merchant.updatedAt = new Date().toISOString();
    
    res.json({
        success: true,
        message: 'API密钥刷新成功',
        data: {
            apiKey: newApiKey
        }
    });
});

// 生成支付二维码接口
router.post('/payment/qrcode', verifyAuth, express.json(), (req, res) => {
    const merchantId = req.auth.merchantId;
    const { amount, description = '' } = req.body;
    
    const merchant = authDB.merchants[merchantId];
    
    if (!merchant) {
        return res.status(404).json({
            success: false,
            message: '商户不存在'
        });
    }
    
    // 检查商户是否有激活的支付通道
    if (!merchant.channels || merchant.channels.length === 0) {
        return res.status(400).json({
            success: false,
            message: '商户尚未配置支付通道'
        });
    }
    
    // 生成唯一的支付订单ID
    const paymentId = 'PAY-' + Date.now() + '-' + Math.random().toString(36).substr(2, 9).toUpperCase();
    const channelPrefix = merchant.channels[0].toUpperCase().substr(0, 2);
    
    // 生成支付链接
    const paymentUrl = `https://pay.secure/merchant/${channelPrefix}-${paymentId}`;
    
    res.json({
        success: true,
        message: '支付二维码生成成功',
        data: {
            paymentId,
            paymentUrl,
            amount,
            description,
            channels: merchant.channels,
            expiresAt: new Date(Date.now() + 30 * 60 * 1000).toISOString() // 30分钟有效期
        }
    });
});

// 检查支付状态接口
router.get('/payment/status/:paymentId', verifyAuth, (req, res) => {
    const { paymentId } = req.params;
    
    // 模拟支付状态检查
    const statuses = ['pending', 'success', 'failed', 'expired'];
    const randomStatus = statuses[Math.floor(Math.random() * statuses.length)];
    
    res.json({
        success: true,
        data: {
            paymentId,
            status: randomStatus,
            amount: 100.00, // 示例金额
            paidAt: randomStatus === 'success' ? new Date().toISOString() : null
        }
    });
});

// 商户注销接口
router.post('/merchant/logout', verifyAuth, (req, res) => {
    const token = req.headers['authorization']?.replace('Bearer ', '');
    
    if (token && authDB.tokens[token]) {
        authDB.tokens[token].revoked = true;
    }
    
    res.json({
        success: true,
        message: '已成功注销'
    });
});

// 健康检查接口
router.get('/health', (req, res) => {
    res.json({
        success: true,
        message: '商户护航系统运行正常',
        timestamp: new Date().toISOString(),
        version: '1.0.0'
    });
});

// 错误处理中间件
router.use((err, req, res, next) => {
    console.error('系统错误:', err);
    
    res.status(500).json({
        success: false,
        message: '系统内部错误，请稍后重试'
    });
});

// 404处理
router.use('*', (req, res) => {
    res.status(404).json({
        success: false,
        message: '接口不存在'
    });
});

module.exports = router;