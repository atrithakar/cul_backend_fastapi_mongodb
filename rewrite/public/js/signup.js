const form = document.getElementById("signup-form");
const clientError = document.getElementById("client-error");

function validatePassword(password) {
  if (password.length < 8 || password.length > 64) {
    return "Password must be 8–64 characters long.";
  }
  if (!/[A-Z]/.test(password)) {
    return "Password must include at least 1 uppercase letter.";
  }
  if (!/[0-9]/.test(password)) {
    return "Password must include at least 1 number.";
  }
  if (!/[^A-Za-z0-9\s]/.test(password)) {
    return "Password must include at least 1 special character.";
  }
  return "";
}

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
    } else {
      errorMessage = validatePassword(password);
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
