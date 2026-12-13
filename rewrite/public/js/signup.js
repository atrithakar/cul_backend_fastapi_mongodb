const form = document.getElementById("signup-form");
const clientError = document.getElementById("client-error");

if (form instanceof HTMLFormElement && clientError instanceof HTMLElement) {
  form.addEventListener("submit", (event) => {
    const usernameInput = document.getElementById("username");
    const passwordInput = document.getElementById("password");

    const username = usernameInput instanceof HTMLInputElement ? usernameInput.value.trim() : "";
    const password = passwordInput instanceof HTMLInputElement ? passwordInput.value : "";

    const usernameRegex = /^[a-zA-Z0-9_]{3,32}$/;
    let errorMessage = "";

    if (!usernameRegex.test(username)) {
      errorMessage =
        "Username must be 3–32 characters and can only contain letters, numbers, and underscores.";
    } else if (password.length < 8) {
      errorMessage = "Password must be at least 8 characters long.";
    }

    if (errorMessage) {
      event.preventDefault();
      clientError.textContent = errorMessage;
      clientError.classList.remove("hidden");
    } else {
      clientError.textContent = "";
      clientError.classList.add("hidden");
    }
  });
}
