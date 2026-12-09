/*
 * ALTCHA proof-of-work item plug-in for Oracle APEX: client side.
 * Fetches a challenge from the plug-in's AJAX callback, finds the number n with
 * SHA-256(salt + n) == challenge, and stores the base64 JSON solution in the item.
 * The search runs in a Web Worker; if the page's CSP forbids blob: workers it
 * runs on the main thread in small slices.
 */
/* global apex */
window.dev_armands_altcha = (function () {
    "use strict";

    // Shared by the worker and the main-thread fallback.
    async function solve(challenge, salt, max, start, isCancelled) {
        const enc = new TextEncoder();
        const target = challenge.toLowerCase();
        for (let n = start || 0; n <= max; n++) {
            const buf = await crypto.subtle.digest("SHA-256", enc.encode(salt + n));
            let hex = "";
            const bytes = new Uint8Array(buf);
            for (let i = 0; i < bytes.length; i++) {
                hex += bytes[i].toString(16).padStart(2, "0");
            }
            if (hex === target) {
                return n;
            }
            if (isCancelled && n % 500 === 0) {
                if (isCancelled()) {
                    return null;
                }
                await new Promise((r) => setTimeout(r, 0)); // let the UI breathe
            }
        }
        return null;
    }

    function inWorker(c) {
        const src =
            "const solve = " + solve.toString() + ";" +
            "onmessage = async (e) => { const c = e.data;" +
            " postMessage(await solve(c.challenge, c.salt, c.maxnumber, 0)); };";
        return new Promise((resolve, reject) => {
            let worker;
            try {
                worker = new Worker(URL.createObjectURL(new Blob([src], { type: "text/javascript" })));
            } catch (e) {
                reject(e);
                return;
            }
            worker.onmessage = (e) => {
                worker.terminate();
                resolve(e.data);
            };
            worker.onerror = (e) => {
                worker.terminate();
                reject(e);
            };
            worker.postMessage(c);
        });
    }

    function payload(c, number, took) {
        return btoa(JSON.stringify({
            algorithm: c.algorithm,
            challenge: c.challenge,
            number: number,
            salt: c.salt,
            signature: c.signature,
            took: took
        }));
    }

    function init(itemId, opt) {
        const widget = document.getElementById(itemId + "_WIDGET");
        const input = document.getElementById(itemId);
        const box = widget.querySelector(".a-Altcha-box");
        const status = widget.querySelector(".a-Altcha-status");
        let running = false;

        function set(state, text) {
            widget.dataset.state = state;
            box.setAttribute("aria-checked", state === "done" ? "true" : "false");
            box.disabled = state === "working" || state === "done";
            status.textContent = text;
        }

        async function run() {
            if (running || widget.dataset.state === "done") {
                return;
            }
            running = true;
            input.value = "";
            set("working", opt.messages.working);
            try {
                const c = await apex.server.plugin(opt.ajaxId, {}, { dataType: "json" });
                const t0 = performance.now();
                let n;
                try {
                    n = await inWorker(c);
                } catch (e) {
                    n = await solve(c.challenge, c.salt, c.maxnumber, 0, () => false);
                }
                if (n === null || n === undefined) {
                    throw new Error("no solution");
                }
                input.value = payload(c, n, Math.round(performance.now() - t0));
                set("done", opt.messages.done);
                apex.jQuery(input).trigger("change");
            } catch (e) {
                set("error", opt.messages.error);
            } finally {
                running = false;
            }
        }

        box.addEventListener("click", run);

        // A solution is single-use. When the page is submitted without a reload
        // (APEX shows validation errors inline), the sent value is spent, so start
        // over once the request has been built.
        apex.jQuery(apex.gPageContext$).on("apexpagesubmit", function () {
            setTimeout(function () {
                if (running) {
                    return;
                }
                set("idle", opt.messages.idle);
                input.value = "";
                if (opt.auto) {
                    run();
                }
            }, 0);
        });
        apex.item.create(itemId, {
            setValue: function () {}, // the value only comes from a solved challenge
            isChanged: function () { return false; },
            reinit: function () { set("idle", opt.messages.idle); input.value = ""; }
        });
        if (opt.auto) {
            run();
        }
    }

    return { init: init, solve: solve, payload: payload };
})();
