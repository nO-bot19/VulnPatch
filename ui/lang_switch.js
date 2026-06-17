/**
 * 简化版语言切换功能
 */
(function() {
  // 翻译字典
  const translations = {
    "zh-CN": {
      "nav.directory": "目录模式",
      "nav.code": "代码模式",
      "input.analyze": "开始分析",
      "input.placeholder.code": "粘贴代码片段...",
      "input.placeholder.repo": "输入本地仓库路径...",
      "input.language.auto": "自动检测",
      "status.idle": "准备就绪",
      "status.scanning": "正在扫描",
      "status.completed": "扫描完成",
      "btn.lang": "中文"
    },
    "en-US": {
      "nav.directory": "Directory Mode",
      "nav.code": "Code Mode",
      "input.analyze": "Start Analysis",
      "input.placeholder.code": "Paste code snippet...",
      "input.placeholder.repo": "Enter local repository path...",
      "input.language.auto": "Auto Detect",
      "status.idle": "Ready",
      "status.scanning": "Scanning",
      "status.completed": "Completed",
      "btn.lang": "English"
    }
  };

  let currentLang = "zh-CN";

  // 初始化
  function init() {
    const langSwitchBtn = document.getElementById('langSwitchBtn');
    if (langSwitchBtn) {
      langSwitchBtn.addEventListener('click', switchLanguage);
    }
    // 初始更新翻译
    updateAllTranslations();
  }

  // 切换语言
  function switchLanguage() {
    currentLang = currentLang === 'zh-CN' ? 'en-US' : 'zh-CN';
    
    // 更新HTML lang属性
    const htmlEl = document.getElementById('html-lang') || document.querySelector('html');
    if (htmlEl) {
      htmlEl.lang = currentLang;
    }

    // 更新页面标题
    document.title = currentLang === 'zh-CN' 
      ? 'VulnPatch - 源代码安全审计平台' 
      : 'VulnPatch - Source Code Security Audit Platform';

    // 更新按钮文字
    const langText = document.getElementById('langText');
    if (langText) {
      langText.textContent = translations[currentLang]["btn.lang"];
    }

    // 更新所有翻译内容
    updateAllTranslations();

    // 更新动态内容
    updateDynamicContent();
  }

  // 更新所有带data-i18n属性的元素
  function updateAllTranslations() {
    const dict = translations[currentLang];
    
    // 更新textContent
    document.querySelectorAll('[data-i18n]').forEach(el => {
      const key = el.getAttribute('data-i18n');
      if (dict[key]) {
        el.textContent = dict[key];
      }
    });

    // 更新placeholder
    document.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
      const key = el.getAttribute('data-i18n-placeholder');
      if (dict[key]) {
        el.placeholder = dict[key];
      }
    });

    // 更新option元素
    document.querySelectorAll('[data-i18n-option]').forEach(el => {
      const key = el.getAttribute('data-i18n-option');
      if (dict[key]) {
        el.textContent = dict[key];
      }
    });
  }

  // 更新动态内容
  function updateDynamicContent() {
    const dict = translations[currentLang];
    const statusBadge = document.getElementById('statusBadge');
    if (statusBadge) {
      const currentText = statusBadge.textContent;
      if (currentText === '准备就绪' || currentText === 'Ready') {
        statusBadge.textContent = dict["status.idle"];
      } else if (currentText === '正在扫描' || currentText === 'Scanning') {
        statusBadge.textContent = dict["status.scanning"];
      } else if (currentText === '扫描完成' || currentText === 'Completed') {
        statusBadge.textContent = dict["status.completed"];
      }
    }
  }

  // DOM加载完成后初始化
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
