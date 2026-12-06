const THEME_STORAGE_KEY = "edupredict-theme";

const applyEduPredictTheme = (theme) => {
    const clean = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", clean);
    document.documentElement.setAttribute("data-bs-theme", clean);

    const icon = document.getElementById("themeToggleIcon");
    const label = document.getElementById("themeToggleText");
    if (icon) {
        icon.className = clean === "dark" ? "bi bi-sun-fill" : "bi bi-moon-stars";
    }
    if (label) {
        label.textContent = clean === "dark" ? "Light" : "Dark";
    }

    if (typeof Chart !== "undefined") {
        const isDark = clean === "dark";
        const textColor = isDark ? "#94a3b8" : "#6b7280";
        const gridColor = isDark ? "rgba(148, 163, 184, 0.14)" : "#e5e7eb";
        Chart.defaults.color = textColor;
        Chart.defaults.borderColor = gridColor;

        Object.values(Chart.instances || {}).forEach((instance) => {
            if (instance.options && instance.options.scales) {
                Object.values(instance.options.scales).forEach((scale) => {
                    if (scale.grid && scale.grid.display !== false) {
                        scale.grid.color = gridColor;
                    }
                    if (scale.ticks) scale.ticks.color = textColor;
                    if (scale.title) scale.title.color = textColor;
                });
            }
            if (instance.options?.plugins?.legend?.labels) {
                instance.options.plugins.legend.labels.color = textColor;
            }
            instance.update("none");
        });
    }
};

try {
    applyEduPredictTheme(localStorage.getItem(THEME_STORAGE_KEY) || "light");
} catch (_e) {
    applyEduPredictTheme("light");
}

document.addEventListener("DOMContentLoaded", () => {
    try {
        applyEduPredictTheme(localStorage.getItem(THEME_STORAGE_KEY) || "light");
    } catch (_e) {
        applyEduPredictTheme("light");
    }

    const themeToggleBtn = document.getElementById("themeToggleBtn");
    if (themeToggleBtn) {
        themeToggleBtn.addEventListener("click", () => {
            const current = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
            const next = current === "dark" ? "light" : "dark";
            try {
                localStorage.setItem(THEME_STORAGE_KEY, next);
            } catch (_e) {
                /* ignore storage restriction */
            }
            applyEduPredictTheme(next);
        });
    }

    // Minimal Topbar Quick Search across role-permitted sidebar pages
    const quickSearchInput = document.getElementById("portalQuickSearch");
    const quickResultsBox = document.getElementById("portalQuickResults");
    if (quickSearchInput && quickResultsBox) {
        const navItems = Array.from(document.querySelectorAll(".sidebar-nav a.nav-link")).map((a) => ({
            label: (a.textContent || "").trim(),
            href: a.getAttribute("href") || "#",
            iconClass: (a.querySelector("i") && a.querySelector("i").className) || "bi bi-arrow-right-short",
        }));

        const renderQuickResults = (query) => {
            const q = (query || "").toLowerCase().trim();
            quickResultsBox.innerHTML = "";
            if (!q) {
                quickResultsBox.classList.add("d-none");
                return;
            }
            const matches = navItems.filter((item) => item.label.toLowerCase().includes(q)).slice(0, 6);
            if (matches.length === 0) {
                const empty = document.createElement("div");
                empty.className = "small text-muted px-3 py-2";
                empty.textContent = "No matching pages found.";
                quickResultsBox.appendChild(empty);
            } else {
                matches.forEach((m, idx) => {
                    const link = document.createElement("a");
                    link.href = m.href;
                    link.className = idx === 0 ? "quick-search-item active" : "quick-search-item";
                    const ic = document.createElement("i");
                    ic.className = m.iconClass;
                    const span = document.createElement("span");
                    span.textContent = m.label;
                    link.append(ic, span);
                    quickResultsBox.appendChild(link);
                });
            }
            quickResultsBox.classList.remove("d-none");
        };

        quickSearchInput.addEventListener("input", () => renderQuickResults(quickSearchInput.value));
        quickSearchInput.addEventListener("keydown", (e) => {
            if (e.key === "Enter") {
                const first = quickResultsBox.querySelector("a.quick-search-item");
                if (first) {
                    e.preventDefault();
                    window.location.href = first.href;
                }
            } else if (e.key === "Escape") {
                quickSearchInput.value = "";
                quickResultsBox.classList.add("d-none");
            }
        });
        document.addEventListener("click", (e) => {
            if (!quickSearchInput.contains(e.target) && !quickResultsBox.contains(e.target)) {
                quickResultsBox.classList.add("d-none");
            }
        });
    }
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    let csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";
    const jsonPostHeaders = () => ({
        "Content-Type": "application/json",
        ...(csrfToken ? { "X-CSRFToken": csrfToken } : {}),
    });

    const syncCsrfTokenInDom = (freshToken) => {
        if (!freshToken) return;
        csrfToken = freshToken;
        if (csrfMeta) csrfMeta.setAttribute("content", freshToken);
        document.querySelectorAll('input[name="csrf_token"]').forEach((inp) => {
            inp.value = freshToken;
        });
    };

    const refreshCsrfToken = async () => {
        try {
            const resp = await fetch("/api/csrf-token", {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store",
            });
            if (resp.ok) {
                const payload = await resp.json();
                if (payload && payload.ok && payload.csrf_token) {
                    syncCsrfTokenInDom(payload.csrf_token);
                    return { ok: true, authRequired: false };
                }
            }
            if (resp.status === 401) {
                return { ok: false, authRequired: true };
            }
        } catch (_e) {
            /* fallback below */
        }
        return { ok: false, authRequired: false };
    };

    const postJsonWithCsrf = async (url, payload = {}) => {
        let resp = await fetch(url, {
            method: "POST",
            credentials: "same-origin",
            headers: jsonPostHeaders(),
            body: JSON.stringify(payload),
        });
        if (resp.status === 403) {
            let errBody = null;
            try {
                errBody = await resp.clone().json();
            } catch (_e) {
                errBody = null;
            }
            const errTxt = (errBody && typeof errBody.error === "string" ? errBody.error : "").toLowerCase();
            if (errBody?.auth_required || errTxt.includes("csrf") || errTxt.includes("session")) {
                const refreshed = await refreshCsrfToken();
                if (refreshed.ok) {
                    resp = await fetch(url, {
                        method: "POST",
                        credentials: "same-origin",
                        headers: jsonPostHeaders(),
                        body: JSON.stringify(payload),
                    });
                }
            }
        }
        return resp;
    };

    // 1. Mobile sidebar toggle with backdrop & responsive cleanup
    const sidebar = document.getElementById("sidebar");
    const sidebarToggle = document.getElementById("sidebarToggle");
    const sidebarClose = document.getElementById("sidebarClose");
    const sidebarBackdrop = document.getElementById("sidebarBackdrop");

    const closeSidebar = () => {
        if (sidebar) sidebar.classList.remove("show");
        if (sidebarBackdrop) sidebarBackdrop.classList.remove("show");
    };

    if (sidebar && sidebarToggle) {
        sidebarToggle.addEventListener("click", () => {
            const willOpen = !sidebar.classList.contains("show");
            sidebar.classList.toggle("show", willOpen);
            if (sidebarBackdrop) sidebarBackdrop.classList.toggle("show", willOpen);
        });
    }

    if (sidebar && sidebarClose) {
        sidebarClose.addEventListener("click", closeSidebar);
    }
    if (sidebarBackdrop) {
        sidebarBackdrop.addEventListener("click", closeSidebar);
    }

    document.querySelectorAll('select[data-auto-submit="true"]').forEach((selectEl) => {
        selectEl.addEventListener("change", () => {
            if (selectEl.form) {
                selectEl.form.submit();
            }
        });
    });

    const togglePasswordBtn = document.getElementById("togglePasswordVisibility");
    const passwordInput = document.getElementById("password");
    if (togglePasswordBtn && passwordInput) {
        togglePasswordBtn.addEventListener("click", () => {
            const isHidden = passwordInput.type === "password";
            passwordInput.type = isHidden ? "text" : "password";
            const icon = togglePasswordBtn.querySelector("i");
            if (icon) {
                icon.className = isHidden ? "bi bi-eye-slash" : "bi bi-eye";
            }
        });
    }

    // Reset form submission state when navigating back (bfcache restore)
    window.addEventListener("pageshow", () => {
        document.querySelectorAll('form[data-submitting="true"]').forEach((form) => {
            delete form.dataset.submitting;
            const btn = form.querySelector('button[type="submit"][data-original-html]');
            if (btn) {
                btn.disabled = false;
                btn.innerHTML = btn.dataset.originalHtml;
            }
        });
    });

    // Prevent accidental double submissions on standard POST forms
    document.querySelectorAll('form[method="POST"], form[method="post"]').forEach((form) => {
        if (form.id === "attendanceCalcForm" || form.dataset.noLoading === "true") return;
        form.addEventListener("submit", (e) => {
            if (typeof form.checkValidity === "function" && !form.checkValidity()) {
                return;
            }
            if (form.dataset.submitting === "true") {
                e.preventDefault();
                return;
            }
            form.dataset.submitting = "true";
            const btn = form.querySelector('button[type="submit"]:not([data-skip-loading])');
            if (btn) {
                btn.disabled = true;
                btn.dataset.originalHtml = btn.innerHTML;
                btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>Working...';
            }
        });
    });

    const readJsonScript = (id) => {
        const el = document.getElementById(id);
        if (!el) return null;
        try {
            return JSON.parse(el.textContent);
        } catch (_e) {
            return null;
        }
    };

    const createLineChart = (canvasId, labels, label, data, color = "#0d6efd") => {
        const canvas = document.getElementById(canvasId);
        if (!canvas || typeof Chart === "undefined" || !labels || labels.length === 0) return;
        const isDarkTheme = document.documentElement.getAttribute("data-theme") === "dark";
        const gridColor = isDarkTheme ? "rgba(148, 163, 184, 0.14)" : "#e5e7eb";
        new Chart(canvas, {
            type: "line",
            data: {
                labels,
                datasets: [
                    {
                        label,
                        data,
                        borderColor: "#5b5ce6",
                        backgroundColor: "rgba(91, 92, 230, 0.12)",
                        fill: true,
                        tension: 0.35,
                        pointRadius: 4,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { beginAtZero: true, max: 100, grid: { color: gridColor } },
                    x: { grid: { display: false } },
                },
            },
        });
    };

    // 2. Dashboard main bar chart
    const chartCanvas = document.getElementById("performanceChart");
    const chartData = readJsonScript("chartData");
    if (chartCanvas && chartData && typeof Chart !== "undefined") {
        new Chart(chartCanvas, {
            type: "bar",
            data: {
                labels: chartData.labels,
                datasets: [
                    {
                        label: "Previous Exam Marks (%)",
                        data: chartData.exam_marks,
                        backgroundColor: "#5b5ce6",
                        borderColor: "#5b5ce6",
                        borderWidth: 0,
                        borderRadius: 8,
                    },
                    {
                        label: "Assignment Marks (%)",
                        data: chartData.assignment_marks,
                        backgroundColor: "rgba(99, 102, 241, 0.45)",
                        borderColor: "#6366f1",
                        borderWidth: 0,
                        borderRadius: 8,
                    },
                    {
                        label: "Attendance (%)",
                        data: chartData.attendance,
                        backgroundColor: "rgba(16, 185, 129, 0.55)",
                        borderColor: "#10b981",
                        borderWidth: 0,
                        borderRadius: 8,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: {
                        beginAtZero: true,
                        max: 100,
                        grid: {
                            color: document.documentElement.getAttribute("data-theme") === "dark"
                                ? "rgba(148, 163, 184, 0.14)"
                                : "#e5e7eb",
                        },
                    },
                    x: { grid: { display: false } },
                },
                plugins: { legend: { position: "top" } },
            },
        });
    }

    // Dashboard Attendance & Exam Trend + Correlation Scatter
    const attTrendData = readJsonScript("attendanceTrendData");
    if (attTrendData) {
        createLineChart("attendanceTrendChart", attTrendData.labels, "Attendance (%)", attTrendData.values, "#0ea5e9");
    }
    const examTrendData = readJsonScript("examTrendData");
    if (examTrendData) {
        createLineChart("examTrendChart", examTrendData.labels, "Exam Average (%)", examTrendData.values, "#0d6efd");
    }

    const corrCanvas = document.getElementById("attendanceCorrelationChart");
    const corrData = readJsonScript("correlationData");
    if (corrCanvas && corrData && corrData.points && corrData.points.length > 0 && typeof Chart !== "undefined") {
        new Chart(corrCanvas, {
            type: "scatter",
            data: {
                datasets: [
                    {
                        label: "Students (Attendance vs Exam)",
                        data: corrData.points,
                        backgroundColor: "rgba(13, 110, 253, 0.8)",
                        pointRadius: 5,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: { title: { display: true, text: "Attendance %" }, min: 50, max: 100 },
                    y: { title: { display: true, text: "Exam Marks %" }, min: 40, max: 100 },
                },
                plugins: {
                    tooltip: {
                        callbacks: {
                            label: (ctx) => `${ctx.raw.label}: Att ${ctx.raw.x}%, Exam ${ctx.raw.y}%`,
                        },
                    },
                },
            },
        });
    }

    // 3. Client-side search filter on Students table
    const searchInput = document.getElementById("studentSearch");
    const studentsTable = document.getElementById("studentsTable");
    if (searchInput && studentsTable) {
        searchInput.addEventListener("input", () => {
            const query = searchInput.value.toLowerCase().trim();
            studentsTable.querySelectorAll("tbody tr").forEach((row) => {
                row.style.display = row.textContent.toLowerCase().includes(query) ? "" : "none";
            });
        });
    }

    // 4. Auto-open Add Student modal on /students/add
    const addModalEl = document.getElementById("addStudentModal");
    if (addModalEl && addModalEl.dataset.openModal === "true" && typeof bootstrap !== "undefined") {
        new bootstrap.Modal(addModalEl).show();
    }

    // 5. Live metric preview on Predict Performance page
    const studentSelect = document.getElementById("studentSelect");
    if (studentSelect) {
        const previewPrev = document.getElementById("previewPrev");
        const previewAtt = document.getElementById("previewAtt");
        const previewAssign = document.getElementById("previewAssign");
        const previewStudy = document.getElementById("previewStudy");

        const updatePreview = () => {
            const selectedOption = studentSelect.options[studentSelect.selectedIndex];
            if (!selectedOption || !selectedOption.value) return;
            if (previewPrev) previewPrev.textContent = `${selectedOption.dataset.prev}%`;
            if (previewAtt) previewAtt.textContent = `${selectedOption.dataset.att}%`;
            if (previewAssign) previewAssign.textContent = `${selectedOption.dataset.assign}%`;
            if (previewStudy) previewStudy.textContent = `${selectedOption.dataset.study} hrs`;
        };
        studentSelect.addEventListener("change", updatePreview);
        updatePreview();
    }

    // 6. Predict comparison chart (Previous vs Predicted vs Actual when available)
    const predChartCanvas = document.getElementById("predictionComparisonChart");
    const predChartData = readJsonScript("predictionChartData");
    if (predChartCanvas && predChartData && predChartData.labels && predChartData.labels.length > 0 && typeof Chart !== "undefined") {
        const datasets = [
            {
                label: "Previous Exam Marks (%)",
                data: predChartData.previous_marks,
                backgroundColor: "rgba(100, 116, 139, 0.55)",
                borderColor: "#64748b",
                borderWidth: 1,
                borderRadius: 6,
            },
            {
                label: "Predicted Final Exam Marks (%)",
                data: predChartData.predicted_marks,
                backgroundColor: "rgba(13, 110, 253, 0.85)",
                borderColor: "#0d6efd",
                borderWidth: 1,
                borderRadius: 6,
            },
        ];
        if (predChartData.actual_marks && predChartData.actual_marks.some((v) => v !== null && v !== undefined)) {
            datasets.push({
                label: "Actual Final Exam Marks (%)",
                data: predChartData.actual_marks,
                backgroundColor: "rgba(25, 135, 84, 0.75)",
                borderColor: "#198754",
                borderWidth: 1,
                borderRadius: 6,
            });
        }
        new Chart(predChartCanvas, {
            type: "bar",
            data: { labels: predChartData.labels, datasets },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { beginAtZero: true, max: 100, grid: { color: "#e2e8f0" } },
                    x: { grid: { display: false } },
                },
                plugins: { legend: { position: "top" } },
            },
        });
    }

    // 7. Student Detail & Analytics Comparison Charts
    const renderComparisonBar = (canvasId, dataObj, primaryLabel) => {
        const canvas = document.getElementById(canvasId);
        if (!canvas || !dataObj || !dataObj.labels || dataObj.labels.length === 0 || typeof Chart === "undefined") return;
        const datasets = [
            {
                label: primaryLabel,
                data: dataObj.student_scores,
                backgroundColor: "rgba(13, 110, 253, 0.85)",
                borderRadius: 6,
            },
            {
                label: "Class Average (%)",
                data: dataObj.class_averages,
                backgroundColor: "rgba(148, 163, 184, 0.55)",
                borderRadius: 6,
            },
        ];
        if (dataObj.compare_label && dataObj.compare_scores && dataObj.compare_scores.length > 0) {
            datasets.push({
                label: dataObj.compare_label,
                data: dataObj.compare_scores,
                backgroundColor: "rgba(14, 165, 233, 0.7)",
                borderRadius: 6,
            });
        }
        new Chart(canvas, {
            type: "bar",
            data: { labels: dataObj.labels, datasets },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { beginAtZero: true, max: 100, grid: { color: "#e2e8f0" } },
                    x: { grid: { display: false } },
                },
            },
        });
    };

    const renderComparisonLine = (canvasId, dataObj) => {
        const canvas = document.getElementById(canvasId);
        if (!canvas || !dataObj || !dataObj.labels || dataObj.labels.length === 0 || typeof Chart === "undefined") return;
        const datasets = [
            {
                label: "Student Score (%)",
                data: dataObj.student_scores,
                borderColor: "#0d6efd",
                backgroundColor: "rgba(13, 110, 253, 0.12)",
                fill: true,
                tension: 0.25,
            },
            {
                label: "Class Average (%)",
                data: dataObj.class_averages,
                borderColor: "#64748b",
                borderDash: [5, 5],
                tension: 0.25,
            },
        ];
        if (dataObj.compare_label && dataObj.compare_scores && dataObj.compare_scores.length > 0) {
            datasets.push({
                label: dataObj.compare_label,
                data: dataObj.compare_scores,
                borderColor: "#0ea5e9",
                tension: 0.25,
            });
        }
        new Chart(canvas, {
            type: "line",
            data: { labels: dataObj.labels, datasets },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { beginAtZero: true, max: 100, grid: { color: "#e2e8f0" } },
                    x: { grid: { display: false } },
                },
            },
        });
    };

    renderComparisonBar("detailSubjectChart", readJsonScript("detailSubjectData"), "Student Subject Avg (%)");
    renderComparisonLine("detailExamChart", readJsonScript("detailExamData"));
    renderComparisonBar("analyticsSubjectChart", readJsonScript("analyticsSubjectData"), "Selected Student (%)");
    renderComparisonLine("analyticsExamChart", readJsonScript("analyticsExamData"));
    renderComparisonBar("studentSubjectChart", readJsonScript("studentSubjectData"), "My Subject Avg (%)");
    renderComparisonLine("studentExamChart", readJsonScript("studentExamData"));
    renderComparisonBar("parentSubjectChart", readJsonScript("parentSubjectData"), "Child Subject Avg (%)");
    renderComparisonLine("parentExamChart", readJsonScript("parentExamData"));

    const analyticsAttData = readJsonScript("analyticsAttendanceData");
    if (analyticsAttData) {
        createLineChart("analyticsAttendanceChart", analyticsAttData.labels, "Attendance (%)", analyticsAttData.values, "#0ea5e9");
    }
    const studentAttData = readJsonScript("studentAttendanceData");
    if (studentAttData) {
        createLineChart("studentAttendanceChart", studentAttData.labels, "My Attendance (%)", studentAttData.values, "#0ea5e9");
    }
    const parentAttData = readJsonScript("parentAttendanceData");
    if (parentAttData) {
        createLineChart("parentAttendanceChart", parentAttData.labels, "Child Attendance (%)", parentAttData.values, "#0ea5e9");
    }

    // 8. Academic AI Chatbot interactions
    const chatbotForm = document.getElementById("chatbotForm");
    const chatInput = document.getElementById("chatInput");
    const chatMessages = document.getElementById("chatMessages");
    const chatbotStudentId = document.getElementById("chatbotStudentId");
    const chatLoading = document.getElementById("chatLoading");
    const chatError = document.getElementById("chatError");
    const chatSendBtn = document.getElementById("chatSendBtn");
    const clearChatBtn = document.getElementById("clearChatBtn");
    const activeContextBadge = document.getElementById("activeContextBadge");

    if (chatMessages) {
        chatMessages.scrollTop = chatMessages.scrollHeight;
    }

    const updateContextBadge = () => {
        if (!chatbotStudentId || !activeContextBadge) return;
        const opt = chatbotStudentId.options[chatbotStudentId.selectedIndex];
        if (opt) {
            activeContextBadge.textContent = opt.textContent.trim();
        }
    };

    if (chatbotStudentId) {
        chatbotStudentId.addEventListener("change", updateContextBadge);
        updateContextBadge();
    }

    const showChatError = (message) => {
        if (!chatError) return;
        if (message) {
            chatError.textContent = message;
            chatError.classList.remove("d-none");
        } else {
            chatError.textContent = "";
            chatError.classList.add("d-none");
        }
    };

    const setChatLoading = (loading) => {
        if (chatLoading) chatLoading.classList.toggle("d-none", !loading);
        if (chatSendBtn) chatSendBtn.disabled = loading;
    };

    const appendBubble = (sender, text, isUser = false) => {
        if (!chatMessages) return;
        const wrapper = document.createElement("div");
        wrapper.className = isUser
            ? "p-3 rounded bg-primary text-white shadow-sm mb-3 ms-auto"
            : "p-3 rounded bg-white border shadow-sm mb-3";
        wrapper.style.maxWidth = "85%";

        const header = document.createElement("div");
        header.className = isUser ? "small fw-semibold opacity-75 mb-1" : "small fw-semibold text-primary mb-1";
        header.textContent = sender;

        const body = document.createElement("div");
        body.className = "small";
        body.style.whiteSpace = "pre-line";
        body.textContent = text;

        wrapper.appendChild(header);
        wrapper.appendChild(body);
        chatMessages.appendChild(wrapper);
        chatMessages.scrollTop = chatMessages.scrollHeight;
    };

    const sendChatQuestion = async (question) => {
        const trimmed = (question || "").trim();
        if (!trimmed) {
            showChatError("Please enter a question before clicking Send.");
            return;
        }
        showChatError("");
        appendBubble("You", trimmed, true);
        const studentIdVal = chatbotStudentId ? chatbotStudentId.value : "";
        setChatLoading(true);

        try {
            const resp = await postJsonWithCsrf("/api/chatbot", {
                question: trimmed,
                student_id: studentIdVal || null,
            });
            const data = await resp.json();
            if (resp.ok && data.ok) {
                const label = data.context_label ? `EduPredict AI (${data.context_label})` : "EduPredict AI";
                appendBubble(label, data.reply, false);
            } else if (data && data.auth_required) {
                showChatError("Your session has expired. Redirecting to login...");
                setTimeout(() => {
                    window.location.href = "/login";
                }, 900);
            } else {
                const errMsg = data.error || "Unable to process your question.";
                showChatError(errMsg);
            }
        } catch (_err) {
            const netErr = "Unable to reach the chatbot server. Please check your connection and try again.";
            showChatError(netErr);
        } finally {
            setChatLoading(false);
        }
    };

    if (chatbotForm && chatInput) {
        chatbotForm.addEventListener("submit", (e) => {
            e.preventDefault();
            const q = chatInput.value.trim();
            if (!q) {
                showChatError("Please enter a question before clicking Send.");
                return;
            }
            chatInput.value = "";
            sendChatQuestion(q);
        });
    }

    document.querySelectorAll(".chatbot-prompt").forEach((btn) => {
        btn.addEventListener("click", () => {
            const q = btn.dataset.question;
            if (q) sendChatQuestion(q);
        });
    });

    if (clearChatBtn) {
        clearChatBtn.addEventListener("click", async () => {
            try {
                const resp = await postJsonWithCsrf("/chatbot/clear", {});
                if (!resp.ok) {
                    const data = await resp.json().catch(() => ({}));
                    showChatError(data.error || "Failed to clear chat history.");
                    return;
                }
                if (chatMessages) {
                    const firstGreeting = chatMessages.firstElementChild;
                    chatMessages.innerHTML = "";
                    if (firstGreeting) chatMessages.appendChild(firstGreeting);
                }
                showChatError("");
            } catch (_err) {
                showChatError("Failed to clear chat history.");
            }
        });
    }

    // 9. What-If Performance Simulator
    const simInitialData = readJsonScript("simulatorInitialData");
    const simChartCanvas = document.getElementById("simulatorChart");
    if (simInitialData && simChartCanvas) {
        const simStudentSelect = document.getElementById("simStudentSelect");
        const simAttendance = document.getElementById("simAttendance");
        const simDailyStudy = document.getElementById("simDailyStudy");
        const simExamMarks = document.getElementById("simExamMarks");
        const simAssignmentMarks = document.getElementById("simAssignmentMarks");

        const simAttendanceVal = document.getElementById("simAttendanceVal");
        const simDailyStudyVal = document.getElementById("simDailyStudyVal");
        const simExamMarksVal = document.getElementById("simExamMarksVal");
        const simAssignmentMarksVal = document.getElementById("simAssignmentMarksVal");

        const actualAttendanceText = document.getElementById("actualAttendanceText");
        const actualStudyText = document.getElementById("actualStudyText");
        const actualExamText = document.getElementById("actualExamText");
        const actualAssignText = document.getElementById("actualAssignText");

        const simCurrentScore = document.getElementById("simCurrentScore");
        const simSimulatedScore = document.getElementById("simSimulatedScore");
        const simDiffValue = document.getElementById("simDiffValue");
        const simPctChange = document.getElementById("simPctChange");
        const simStatusLabel = document.getElementById("simStatusLabel");
        const simDiffBox = document.getElementById("simDiffBox");
        const simStudentSubheader = document.getElementById("simStudentSubheader");
        const simModelLabel = document.getElementById("simModelLabel");
        const simIncompleteNotice = document.getElementById("simIncompleteNotice");
        const simError = document.getElementById("simError");
        const simLoading = document.getElementById("simLoading");
        const simInsightsList = document.getElementById("simInsightsList");
        const simResetBtn = document.getElementById("simResetBtn");
        const simAskChatbotLink = document.getElementById("simAskChatbotLink");

        const scenarioAttQuestion = document.getElementById("scenarioAttQuestion");
        const scenarioAttendanceResult = document.getElementById("scenarioAttendanceResult");
        const scenarioAttendanceBtn = document.getElementById("scenarioAttendanceBtn");
        const scenarioStudyResult = document.getElementById("scenarioStudyResult");
        const scenarioStudyBtn = document.getElementById("scenarioStudyBtn");
        const simTargetScore = document.getElementById("simTargetScore");
        const simTargetResult = document.getElementById("simTargetResult");
        const simTargetBtn = document.getElementById("simTargetBtn");

        let currentSimState = simInitialData;
        let simDebounceTimer = null;

        let simChart = null;
        if (typeof Chart !== "undefined") {
            const isDarkSim = document.documentElement.getAttribute("data-theme") === "dark";
            simChart = new Chart(simChartCanvas, {
                type: "bar",
                data: {
                    labels: ["Actual Exam", "Current Forecast", "Simulated Forecast"],
                    datasets: [
                        {
                            label: "Score (out of 100)",
                            data: [
                                simInitialData.baseline.previous_exam_marks,
                                simInitialData.current_prediction,
                                simInitialData.simulated_prediction,
                            ],
                            backgroundColor: [
                                "rgba(100, 116, 139, 0.72)",
                                "rgba(91, 92, 230, 0.85)",
                                "rgba(16, 185, 129, 0.9)",
                            ],
                            borderRadius: 10,
                            barThickness: 42,
                        },
                    ],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        y: {
                            beginAtZero: true,
                            max: 100,
                            grid: { color: isDarkSim ? "rgba(148, 163, 184, 0.14)" : "#e5e7eb" },
                        },
                        x: { grid: { display: false } },
                    },
                    plugins: { legend: { display: false } },
                },
            });
        }

        const setSimError = (msg) => {
            if (!simError) return;
            if (msg) {
                simError.textContent = msg;
                simError.classList.remove("d-none");
            } else {
                simError.textContent = "";
                simError.classList.add("d-none");
            }
        };

        const setSimLoading = (loading) => {
            if (simLoading) simLoading.classList.toggle("d-none", !loading);
        };

        const syncSliderLabels = () => {
            const att = parseFloat(simAttendance.value);
            const daily = parseFloat(simDailyStudy.value);
            const weekly = Math.round(daily * 7 * 10) / 10;
            const exam = parseFloat(simExamMarks.value);
            const assign = parseFloat(simAssignmentMarks.value);

            if (simAttendanceVal) simAttendanceVal.textContent = `${att}%`;
            if (simDailyStudyVal) simDailyStudyVal.textContent = `${daily} hrs/day (${weekly} hrs/wk)`;
            if (simExamMarksVal) simExamMarksVal.textContent = `${exam}%`;
            if (simAssignmentMarksVal) simAssignmentMarksVal.textContent = `${assign}%`;
        };

        const applySimulationResult = (data) => {
            currentSimState = data;
            if (simCurrentScore) simCurrentScore.textContent = data.current_prediction;
            if (simSimulatedScore) simSimulatedScore.textContent = data.simulated_prediction;
            if (simStudentSubheader) simStudentSubheader.textContent = `${data.student.student_name} (${data.student.student_id})`;
            if (simModelLabel) simModelLabel.innerHTML = `<i class="bi bi-cpu-fill me-1"></i>${data.prediction_label}`;
            if (simIncompleteNotice) simIncompleteNotice.classList.toggle("d-none", !data.baseline.has_incomplete_data);
            if (simAskChatbotLink) simAskChatbotLink.href = `/chatbot?student_id=${encodeURIComponent(data.student.student_id)}`;

            if (actualAttendanceText) actualAttendanceText.textContent = `${data.baseline.attendance_percentage}%`;
            if (actualStudyText) actualStudyText.textContent = `${data.baseline.daily_study_hours} hrs/day`;
            if (actualExamText) actualExamText.textContent = `${data.baseline.previous_exam_marks}%`;
            if (actualAssignText) actualAssignText.textContent = `${data.baseline.assignment_marks}%`;
            if (scenarioAttQuestion) {
                scenarioAttQuestion.textContent = `What if I improve my attendance from ${data.baseline.attendance_percentage}% to 90%?`;
            }

            const diff = data.difference;
            const sign = diff > 0 ? "+" : "";
            const pctStr = data.percentage_change !== null ? `${data.percentage_change > 0 ? "+" : ""}${data.percentage_change}%` : "N/A";
            if (simDiffValue) simDiffValue.textContent = `${sign}${diff}`;
            if (simPctChange) simPctChange.textContent = `${pctStr} vs current`;

            if (simStatusLabel && simDiffBox && simDiffValue) {
                simDiffValue.classList.remove("text-success", "text-danger", "text-secondary");
                simDiffBox.classList.remove("border-success", "border-danger", "bg-success-subtle", "bg-danger-subtle");
                if (data.trend === "improved") {
                    simStatusLabel.className = "badge bg-success-subtle text-success rounded-pill px-2 py-1";
                    simStatusLabel.innerHTML = `<i class="bi bi-arrow-up-circle me-1"></i>Improved (${sign}${diff})`;
                    simDiffValue.classList.add("text-success");
                    simDiffBox.classList.add("border-success", "bg-success-subtle");
                } else if (data.trend === "declined") {
                    simStatusLabel.className = "badge bg-danger-subtle text-danger rounded-pill px-2 py-1";
                    simStatusLabel.innerHTML = `<i class="bi bi-arrow-down-circle me-1"></i>Declined (${diff})`;
                    simDiffValue.classList.add("text-danger");
                    simDiffBox.classList.add("border-danger", "bg-danger-subtle");
                } else {
                    simStatusLabel.className = "badge bg-secondary-subtle text-secondary rounded-pill px-2 py-1";
                    simStatusLabel.innerHTML = `Unchanged (0.00 marks)`;
                    simDiffValue.classList.add("text-secondary");
                }
            }

            if (simInsightsList && Array.isArray(data.insights)) {
                simInsightsList.innerHTML = "";
                data.insights.forEach((txt) => {
                    const li = document.createElement("li");
                    li.className = "list-group-item px-0 py-2 small";
                    const icon = document.createElement("i");
                    icon.className = "bi bi-check2-circle text-primary me-2";
                    li.appendChild(icon);
                    li.appendChild(document.createTextNode(txt));
                    simInsightsList.appendChild(li);
                });
            }

            if (simChart) {
                simChart.data.datasets[0].data = [
                    data.baseline.previous_exam_marks,
                    data.current_prediction,
                    data.simulated_prediction,
                ];
                simChart.update();
            }
        };

        const runSimPredict = async () => {
            setSimError("");
            setSimLoading(true);
            try {
                const resp = await postJsonWithCsrf("/api/simulator/predict", {
                    student_id: simStudentSelect ? simStudentSelect.value : currentSimState.student.student_id,
                    attendance_percentage: parseFloat(simAttendance.value),
                    daily_study_hours: parseFloat(simDailyStudy.value),
                    previous_exam_marks: parseFloat(simExamMarks.value),
                    assignment_marks: parseFloat(simAssignmentMarks.value),
                });
                const data = await resp.json();
                if (!resp.ok || !data.ok) {
                    setSimError(data.error || "Simulation failed.");
                    return null;
                }
                applySimulationResult(data);
                return data;
            } catch (_err) {
                setSimError("Network error while calculating simulated prediction.");
                return null;
            } finally {
                setSimLoading(false);
            }
        };

        document.querySelectorAll(".sim-slider").forEach((slider) => {
            slider.addEventListener("input", () => {
                syncSliderLabels();
                clearTimeout(simDebounceTimer);
                simDebounceTimer = setTimeout(runSimPredict, 180);
            });
        });

        const loadStudentBaseline = async (studentId) => {
            setSimError("");
            setSimLoading(true);
            try {
                const resp = await fetch(`/api/simulator/student/${encodeURIComponent(studentId)}`);
                const data = await resp.json();
                if (!resp.ok || !data.ok) {
                    setSimError(data.error || "Unable to load student baseline.");
                    return;
                }
                simAttendance.value = data.baseline.attendance_percentage;
                simDailyStudy.value = data.baseline.daily_study_hours;
                simExamMarks.value = data.baseline.previous_exam_marks;
                simAssignmentMarks.value = data.baseline.assignment_marks;
                syncSliderLabels();
                applySimulationResult(data);
                if (scenarioAttendanceResult) {
                    scenarioAttendanceResult.textContent = "Click below to set attendance to 90% and compare against current prediction.";
                }
                if (scenarioStudyResult) {
                    scenarioStudyResult.textContent = "Click below to set daily study to 3 hours/day (21 hrs/week) and compare predictions.";
                }
                if (simTargetResult) {
                    simTargetResult.className = "small text-muted mb-2 mb-lg-0";
                    simTargetResult.textContent = "Enter your goal score to find the next exam marks needed with your current slider settings.";
                }
            } catch (_err) {
                setSimError("Network error while loading student academic data.");
            } finally {
                setSimLoading(false);
            }
        };

        if (simStudentSelect && simStudentSelect.tagName === "SELECT") {
            simStudentSelect.addEventListener("change", () => {
                loadStudentBaseline(simStudentSelect.value);
            });
        }

        if (simResetBtn) {
            simResetBtn.addEventListener("click", () => {
                const b = currentSimState.baseline;
                simAttendance.value = b.attendance_percentage;
                simDailyStudy.value = b.daily_study_hours;
                simExamMarks.value = b.previous_exam_marks;
                simAssignmentMarks.value = b.assignment_marks;
                syncSliderLabels();
                if (simTargetResult) {
                    simTargetResult.className = "small text-muted mb-2 mb-lg-0";
                    simTargetResult.textContent = "Enter your goal score to find the next exam marks needed with your current slider settings.";
                }
                runSimPredict();
            });
        }

        if (scenarioAttendanceBtn) {
            scenarioAttendanceBtn.addEventListener("click", async () => {
                const b = currentSimState.baseline;
                simAttendance.value = 90;
                simDailyStudy.value = b.daily_study_hours;
                simExamMarks.value = b.previous_exam_marks;
                simAssignmentMarks.value = b.assignment_marks;
                syncSliderLabels();
                const res = await runSimPredict();
                if (res && scenarioAttendanceResult) {
                    const sign = res.difference >= 0 ? "+" : "";
                    scenarioAttendanceResult.textContent =
                        `At 90% attendance (from ${b.attendance_percentage}%), predicted score is ${res.simulated_prediction}/100 (${sign}${res.difference} marks vs current ${res.current_prediction}/100).`;
                }
            });
        }

        if (scenarioStudyBtn) {
            scenarioStudyBtn.addEventListener("click", async () => {
                const b = currentSimState.baseline;
                // Compute 1 hr/day vs 3 hrs/day comparison and apply 3 hrs/day to sliders
                simAttendance.value = b.attendance_percentage;
                simDailyStudy.value = 1;
                simExamMarks.value = b.previous_exam_marks;
                simAssignmentMarks.value = b.assignment_marks;
                syncSliderLabels();
                const oneHrRes = await runSimPredict();

                simDailyStudy.value = 3;
                syncSliderLabels();
                const threeHrRes = await runSimPredict();
                if (threeHrRes && scenarioStudyResult) {
                    const sign = threeHrRes.difference >= 0 ? "+" : "";
                    const vsOne = oneHrRes ? Math.round((threeHrRes.simulated_prediction - oneHrRes.simulated_prediction) * 100) / 100 : null;
                    const vsOneNote = vsOne !== null ? ` (+${vsOne} marks compared to 1 hr/day at ${oneHrRes.simulated_prediction}/100)` : "";
                    scenarioStudyResult.textContent =
                        `At 3 hrs/day (21 hrs/wk), predicted score is ${threeHrRes.simulated_prediction}/100 (${sign}${threeHrRes.difference} marks vs current ${threeHrRes.current_prediction}/100)${vsOneNote}.`;
                }
            });
        }

        if (simTargetBtn && simTargetScore) {
            simTargetBtn.addEventListener("click", async () => {
                setSimError("");
                setSimLoading(true);
                try {
                    const resp = await postJsonWithCsrf("/api/simulator/target", {
                        student_id: simStudentSelect ? simStudentSelect.value : currentSimState.student.student_id,
                        target_score: parseFloat(simTargetScore.value),
                        attendance_percentage: parseFloat(simAttendance.value),
                        daily_study_hours: parseFloat(simDailyStudy.value),
                        assignment_marks: parseFloat(simAssignmentMarks.value),
                    });
                    const data = await resp.json();
                    if (!resp.ok || !data.ok) {
                        if (simTargetResult) simTargetResult.textContent = data.error || "Invalid target score.";
                        setSimError(data.error || "Unable to compute target score.");
                        return;
                    }
                    if (simTargetResult) {
                        simTargetResult.className = data.achievable ? "small text-success fw-semibold mb-2 mb-lg-0" : "small text-danger fw-semibold mb-2 mb-lg-0";
                        simTargetResult.textContent = data.message;
                    }
                } catch (_err) {
                    setSimError("Network error while calculating required target marks.");
                } finally {
                    setSimLoading(false);
                }
            });
        }
    }

    // 7. Attendance Shortage Calculator (live API updates + Chart.js comparison + presets)
    const attForm = document.getElementById("attendanceCalcForm");
    if (attForm) {
        const totalEl = document.getElementById("calcTotalClasses");
        const attendedEl = document.getElementById("calcAttendedClasses");
        const targetEl = document.getElementById("calcTargetPct");
        const futureAttEl = document.getElementById("simFutureAttended");
        const futureMissEl = document.getElementById("simFutureMissed");
        const windowEl = document.getElementById("scenarioWindowInput");
        const resetBtn = document.getElementById("attResetBtn");
        const errBox = document.getElementById("attCalcError");
        const emptyBox = document.getElementById("attEmptyState");
        const resultsBox = document.getElementById("attResultsContainer");
        const modeTextEl = document.getElementById("calcModeText");
        const compCanvas = document.getElementById("attendanceComparisonChart");
        const officialPct = readJsonScript("attOfficialPctData");
        let attChartInstance = null;

        const badgeClassForColor = (color) => {
            if (color === "success") return "bg-success-subtle text-success";
            if (color === "warning") return "bg-warning-subtle text-warning-emphasis";
            return "bg-danger-subtle text-danger";
        };

        const textClassForColor = (color) => {
            if (color === "warning") return "text-warning-emphasis";
            return `text-${color}`;
        };

        const syncHiddenFormFields = () => {
            const hAtt = document.getElementById("formFutureAttended");
            const hMiss = document.getElementById("formFutureMissed");
            const hWin = document.getElementById("formUpcomingWindow");
            if (hAtt && futureAttEl) hAtt.value = futureAttEl.value || "0";
            if (hMiss && futureMissEl) hMiss.value = futureMissEl.value || "0";
            if (hWin && windowEl) hWin.value = windowEl.value || "10";
        };

        const renderComparisonChart = (data) => {
            if (!compCanvas || typeof Chart === "undefined" || !data) return;
            const labels = [];
            const values = [];
            const colors = [];

            if (typeof officialPct === "number") {
                labels.push("Official Record");
                values.push(officialPct);
                colors.push("rgba(100, 116, 139, 0.75)");
            }
            labels.push("Current Input", "What-If Projected", "Required Target");
            values.push(data.current_percentage, data.what_if.projected_percentage, data.target_percentage);
            colors.push(
                "rgba(91, 92, 230, 0.88)",
                data.what_if.status_color === "success"
                    ? "rgba(16, 185, 129, 0.88)"
                    : data.what_if.status_color === "warning"
                        ? "rgba(245, 158, 11, 0.88)"
                        : "rgba(239, 68, 68, 0.88)",
                "rgba(99, 102, 241, 0.4)"
            );

            if (attChartInstance) {
                attChartInstance.data.labels = labels;
                attChartInstance.data.datasets[0].data = values;
                attChartInstance.data.datasets[0].backgroundColor = colors;
                attChartInstance.update();
            } else {
                attChartInstance = new Chart(compCanvas, {
                    type: "bar",
                    data: {
                        labels,
                        datasets: [
                            {
                                label: "Attendance (%)",
                                data: values,
                                backgroundColor: colors,
                                borderRadius: 6,
                            },
                        ],
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: {
                            y: { beginAtZero: true, max: 100, grid: { color: "#e2e8f0" } },
                            x: { grid: { display: false } },
                        },
                        plugins: { legend: { display: false } },
                    },
                });
            }
        };

        const renderAttendanceResults = (data) => {
            if (!data) return;
            if (errBox) {
                errBox.classList.add("d-none");
                errBox.textContent = "";
            }
            if (emptyBox) emptyBox.classList.add("d-none");
            if (resultsBox) resultsBox.classList.remove("d-none");

            const setText = (id, text) => {
                const el = document.getElementById(id);
                if (el) el.textContent = text;
            };

            const sign = data.diff_from_target >= 0 ? "+" : "";
            setText("cardCurrentPct", `${data.current_percentage}%`);
            setText("cardDiffSub", `${sign}${data.diff_from_target}% vs target`);
            setText("cardClassesNeeded", data.classes_needed_display);
            setText("cardAllowableMisses", String(data.allowable_misses));
            setText("attRatioLabel", `(${data.classes_attended} / ${data.total_classes} classes)`);

            const neededSub = document.getElementById("cardNeededSub");
            if (neededSub) {
                if (data.impossible_100) {
                    neededSub.textContent = "100% unreachable after absence";
                } else if (data.classes_needed > 0) {
                    neededSub.textContent = `Reaches ${data.needed_after_attended}/${data.needed_after_total} (${data.needed_after_percentage}%)`;
                } else {
                    neededSub.textContent = `Target ${data.target_percentage}% already met`;
                }
            }

            const missSub = document.getElementById("cardMissSub");
            if (missSub) {
                if (data.allowable_misses > 0) {
                    missSub.textContent = `Stays safe at ${data.classes_attended}/${data.safe_after_total} (${data.safe_after_percentage}%)`;
                } else {
                    missSub.textContent = "Classes you can skip safely";
                }
            }

            const statusBadge = document.getElementById("attStatusBadge");
            if (statusBadge) {
                statusBadge.className = `badge ${badgeClassForColor(data.status_color)} px-3 py-2`;
                statusBadge.textContent = data.status_label;
            }

            const marker = document.getElementById("attTargetMarker");
            const markerText = document.getElementById("attTargetMarkerText");
            const targetLine = document.getElementById("attTargetLine");
            const progBar = document.getElementById("attProgressBar");
            const progText = document.getElementById("attProgressText");

            const markerLeft = Math.max(4, Math.min(96, data.target_percentage));
            if (marker) marker.style.left = `${markerLeft}%`;
            if (markerText) markerText.textContent = `${data.target_percentage}%`;
            if (targetLine) targetLine.style.left = `${Math.max(0, Math.min(100, data.target_percentage))}%`;
            if (progBar) {
                progBar.className = `progress-bar bg-${data.status_color}`;
                progBar.style.width = `${Math.max(0, Math.min(100, data.current_percentage))}%`;
            }
            if (progText) progText.textContent = `${data.current_percentage}%`;

            const reqAlert = document.getElementById("requiredClassesAlert");
            if (reqAlert) {
                reqAlert.className = `alert ${data.target_achieved ? "alert-success" : "alert-danger"} mb-2`;
                reqAlert.textContent = data.required_message;
            }

            const missAlert = document.getElementById("allowableMissesAlert");
            if (missAlert) {
                const cls = data.current_percentage < data.target_percentage
                    ? "alert-danger"
                    : data.allowable_misses > 0
                        ? "alert-success"
                        : "alert-warning";
                missAlert.className = `alert ${cls} mb-2`;
                missAlert.textContent = data.miss_message;
            }

            // What-If section
            const w = data.what_if;
            const wSign = w.diff_from_target >= 0 ? "+" : "";
            setText("simCurrPct", `${data.current_percentage}%`);
            setText("simProjPct", `${w.projected_percentage}%`);
            setText("simTargetPct", `${data.target_percentage}%`);
            setText("simDiffPct", `${wSign}${w.diff_from_target}%`);
            const simStatusBadge = document.getElementById("simStatusBadge");
            if (simStatusBadge) {
                simStatusBadge.className = `badge ${badgeClassForColor(w.status_color)}`;
                simStatusBadge.textContent = w.status_label;
            }

            // Scenarios grid built cleanly with DOM nodes
            const grid = document.getElementById("scenarioCardsGrid");
            if (grid) {
                grid.innerHTML = "";
                data.scenarios.forEach((sc) => {
                    const col = document.createElement("div");
                    col.className = "col-md-4";
                    const card = document.createElement("div");
                    card.className = "card border h-100";
                    const body = document.createElement("div");
                    body.className = "card-body";

                    const top = document.createElement("div");
                    top.className = "d-flex justify-content-between align-items-center mb-2";
                    const codeEl = document.createElement("span");
                    codeEl.className = "fw-bold text-primary-dark";
                    codeEl.textContent = sc.code;
                    const badge = document.createElement("span");
                    badge.className = `badge ${badgeClassForColor(sc.status_color)}`;
                    badge.textContent = sc.status_label;
                    top.append(codeEl, badge);

                    const descEl = document.createElement("div");
                    descEl.className = "small text-muted mb-2";
                    descEl.textContent = sc.description;

                    const pctEl = document.createElement("div");
                    pctEl.className = `h4 fw-bold ${textClassForColor(sc.status_color)} mb-1`;
                    pctEl.textContent = `${sc.projected_percentage}%`;

                    const ratioEl = document.createElement("div");
                    ratioEl.className = "small text-muted mb-2";
                    const sSign = sc.diff_from_target >= 0 ? "+" : "";
                    ratioEl.textContent = `${sc.projected_attended} / ${sc.projected_total} classes (${sSign}${sc.diff_from_target}% vs target)`;

                    const maintEl = document.createElement("div");
                    maintEl.className = `small fw-semibold ${sc.maintains_target ? "text-success" : "text-danger"}`;
                    maintEl.textContent = sc.maintains_target ? "Maintains target" : "Below target";

                    body.append(top, descEl, pctEl, ratioEl, maintEl);
                    card.appendChild(body);
                    col.appendChild(card);
                    grid.appendChild(col);
                });
            }

            // Insights list built cleanly with DOM nodes
            const insightsUl = document.getElementById("attInsightsList");
            if (insightsUl) {
                insightsUl.innerHTML = "";
                data.insights.forEach((line) => {
                    const li = document.createElement("li");
                    li.className = "list-group-item px-0";
                    const icon = document.createElement("i");
                    icon.className = "bi bi-info-circle-fill text-primary me-2";
                    li.appendChild(icon);
                    li.appendChild(document.createTextNode(line));
                    insightsUl.appendChild(li);
                });
            }

            renderComparisonChart(data);
        };

        const runLiveCalculation = async (modeLabel) => {
            syncHiddenFormFields();
            if (!totalEl || !attendedEl || !targetEl) return;
            if (modeLabel && modeTextEl) modeTextEl.textContent = modeLabel;

            const rawTot = totalEl.value.trim();
            const rawAtt = attendedEl.value.trim();
            if (!rawTot || !rawAtt) {
                if (errBox) {
                    errBox.classList.add("d-none");
                    errBox.textContent = "";
                }
                if (resultsBox) resultsBox.classList.add("d-none");
                if (emptyBox) emptyBox.classList.remove("d-none");
                return;
            }

            try {
                const resp = await postJsonWithCsrf("/api/student/attendance-calculator", {
                    total_classes: rawTot,
                    classes_attended: rawAtt,
                    target_percentage: targetEl.value,
                    future_attended: futureAttEl ? futureAttEl.value || 0 : 0,
                    future_missed: futureMissEl ? futureMissEl.value || 0 : 0,
                    upcoming_window: windowEl ? windowEl.value || 10 : 10,
                });
                const payload = await resp.json();
                if (!resp.ok || !payload.ok) {
                    if (errBox) {
                        errBox.textContent = payload.error || "Invalid attendance inputs.";
                        errBox.classList.remove("d-none");
                    }
                    if (resultsBox) resultsBox.classList.add("d-none");
                    if (emptyBox) emptyBox.classList.add("d-none");
                    return;
                }
                renderAttendanceResults(payload.result);
            } catch (_err) {
                if (errBox) {
                    errBox.textContent = "Unable to connect to calculator service.";
                    errBox.classList.remove("d-none");
                }
                if (resultsBox) resultsBox.classList.add("d-none");
                if (emptyBox) emptyBox.classList.add("d-none");
            }
        };

        let attDebounce = null;
        const scheduleCalc = (modeLabel) => {
            clearTimeout(attDebounce);
            attDebounce = setTimeout(() => runLiveCalculation(modeLabel), 120);
        };

        [totalEl, attendedEl, targetEl].forEach((el) => {
            if (el) el.addEventListener("input", () => scheduleCalc("Manual Calculation"));
        });
        [futureAttEl, futureMissEl, windowEl].forEach((el) => {
            if (el) el.addEventListener("input", () => scheduleCalc("What-If Simulation"));
        });

        document.querySelectorAll(".att-target-preset").forEach((btn) => {
            btn.addEventListener("click", () => {
                if (targetEl) {
                    targetEl.value = btn.getAttribute("data-target") || "75";
                    runLiveCalculation("Manual Calculation");
                }
            });
        });

        if (resetBtn) {
            resetBtn.addEventListener("click", () => {
                const defTot = resetBtn.getAttribute("data-official-total") || "";
                const defAtt = resetBtn.getAttribute("data-official-attended") || "";
                if (totalEl) totalEl.value = defTot;
                if (attendedEl) attendedEl.value = defAtt;
                if (targetEl) targetEl.value = "75";
                if (futureAttEl) futureAttEl.value = "5";
                if (futureMissEl) futureMissEl.value = "0";
                if (windowEl) windowEl.value = "10";
                if (errBox) errBox.classList.add("d-none");
                if (defTot && defAtt) {
                    runLiveCalculation("Actual Attendance");
                } else {
                    if (modeTextEl) modeTextEl.textContent = "Manual Calculation";
                    if (emptyBox) emptyBox.classList.remove("d-none");
                    if (resultsBox) resultsBox.classList.add("d-none");
                }
            });
        }

        const initialAttData = readJsonScript("attCalculatorInitialData");
        if (initialAttData) {
            renderComparisonChart(initialAttData);
        }
    }
});
