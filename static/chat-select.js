// Press-and-hold selection for the Messages pages (templates/device_journal.html and
// device_conversation.html), like a texting app: hold a conversation or message to start
// selecting, tap more to add or remove them, then Delete in the top bar. Right-click does the
// same with a mouse. Items carry data-select-id; the page's #chat-delete-form gets one `ids`
// field per selected item when it's submitted.
(function () {
    var form = document.getElementById("chat-delete-form");
    if (!form) return;
    var items = Array.prototype.slice.call(document.querySelectorAll("[data-select-id]"));
    var count = document.getElementById("chat-select-count");
    var selected = {};
    var selecting = false;
    var swallowClick = false;
    var HOLD_MS = 450;

    function size() {
        return Object.keys(selected).length;
    }

    function render() {
        if (selecting && size() === 0) selecting = false;
        document.body.classList.toggle("chat-selecting", selecting);
        items.forEach(function (el) {
            el.classList.toggle("chat-selected", !!selected[el.getAttribute("data-select-id")]);
        });
        count.textContent = size() + " selected";
    }

    function select(el) {
        selecting = true;
        selected[el.getAttribute("data-select-id")] = true;
        render();
    }

    function toggle(el) {
        var id = el.getAttribute("data-select-id");
        if (selected[id]) delete selected[id];
        else selected[id] = true;
        render();
    }

    items.forEach(function (el) {
        var timer = null;
        var startX = 0;
        var startY = 0;

        function cancel() {
            if (timer) clearTimeout(timer);
            timer = null;
        }

        el.addEventListener("pointerdown", function (e) {
            if (e.button) return; // left button / touch only - right-click is the contextmenu below
            swallowClick = false;
            startX = e.clientX;
            startY = e.clientY;
            cancel();
            timer = setTimeout(function () {
                timer = null;
                swallowClick = true; // the click that ends this hold isn't a tap
                select(el);
                if (navigator.vibrate) navigator.vibrate(15);
            }, HOLD_MS);
        });
        el.addEventListener("pointermove", function (e) {
            if (timer && Math.abs(e.clientX - startX) + Math.abs(e.clientY - startY) > 10) cancel();
        });
        el.addEventListener("pointerup", cancel);
        el.addEventListener("pointercancel", cancel);
        el.addEventListener("pointerleave", cancel);

        // A long press on Android (and a right-click) fires this - no browser menu, select instead.
        el.addEventListener("contextmenu", function (e) {
            e.preventDefault();
            cancel();
            if (!selected[el.getAttribute("data-select-id")]) {
                swallowClick = true;
                select(el);
            }
        });

        // While selecting, a tap adds or removes the item instead of opening it.
        el.addEventListener("click", function (e) {
            if (swallowClick) {
                swallowClick = false;
                e.preventDefault();
                e.stopPropagation();
                return;
            }
            if (!selecting) return;
            e.preventDefault();
            e.stopPropagation();
            toggle(el);
        }, true);
    });

    document.getElementById("chat-select-cancel").addEventListener("click", function () {
        selected = {};
        render();
    });

    form.addEventListener("submit", function (e) {
        var n = size();
        var what = n === 1 ? form.getAttribute("data-one") : n + " " + form.getAttribute("data-many");
        if (!n || !confirm("Delete " + what + "? This removes it from this server only - the phone keeps its own copy.")) {
            e.preventDefault();
            return;
        }
        Object.keys(selected).forEach(function (id) {
            var input = document.createElement("input");
            input.type = "hidden";
            input.name = "ids";
            input.value = id;
            form.appendChild(input);
        });
    });

    document.addEventListener("keydown", function (e) {
        if (e.key === "Escape" && selecting) {
            selected = {};
            render();
        }
    });
})();
