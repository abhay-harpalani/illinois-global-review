let body, citation, form;

function setup() {
	body = document.getElementById("body");
	body.value = convertToMarkdown(body.value);
	citation = document.getElementById("citation");
	citation.value = convertToMarkdown(citation.value);

	body.addEventListener("input", eventCallbackBody);
	citation.addEventListener("input", eventCallbackCitation);
	setVal(body, "rendered-showdown-body");
	setVal(citation, "rendered-showdown-citation");

	form = document.getElementById("edit-form");
	form.onsubmit = async (e) => {
		e.preventDefault();
		const form = e.currentTarget;
		const url = form.action;
		const saveButton = form.querySelector("button[type=submit]");

		// otherwise pressing the button twice makes two articles
		saveButton.disabled = true;
		try {
			const formData = new FormData(form);

			const bodyHTML = convertToHTML(formData.get("body"))
			formData.set("body", bodyHTML)
			const citationHTML = convertToHTML(formData.get("citation"))
			formData.set("citation", citationHTML)

			const response = await fetch(url, {
				method: 'POST',
				body: formData
			});
			if (response.redirected) {
				window.location.href = response.url;
				return;
			}
			// not redirected -> the article was not saved, show the errors without reloading so that no work is lost
			const page = new DOMParser().parseFromString(await response.text(), "text/html");
			const errors = [...page.querySelectorAll("#form-errors li")].map((li) => li.textContent);
			if (errors.length > 0) {
				showErrors(errors);
			} else if (response.status === 403) {
				showErrors(["Not saved: you are logged out. Log in from another tab, then press Save again."]);
			} else if (response.status === 413) {
				showErrors(["Not saved: the cover image is too large (the limit is 16 MB)."]);
			} else {
				showErrors([`Not saved: the server returned an error (${response.status}).`]);
			}
		} catch (error) {
			console.error(error);
			showErrors(["Not saved: could not reach the server."]);
		}
		saveButton.disabled = false;
	}
}

function showErrors(errors) {
	const list = document.getElementById("form-errors");
	list.replaceChildren(...errors.map((message) => {
		const item = document.createElement("li");
		item.textContent = message;
		return item;
	}));
	list.scrollIntoView({block: "center"});
}

function eventCallbackBody(event) {
	setVal(event.target, "rendered-showdown-body");
}

function eventCallbackCitation(event) {
	setVal(event.target, "rendered-showdown-citation");
}

function setVal(elem, target) {
	document.getElementById(target).innerHTML = convertToHTML(elem.value);
}

function convertToHTML(md) {
	const converter = new showdown.Converter();
	converter.setOption('simpleLineBreaks', true);
	return converter.makeHtml(md);
}

function convertToMarkdown(html) {
	const converter = new showdown.Converter();
	converter.setOption('simpleLineBreaks', true);
	// showdown turns a line break into '<br>' and a blank line, which would become a new paragraph when saved
	return converter.makeMarkdown(html).replace(/<br\s*\/?>\n\n[ ]?/g, "\n");
}