
document.addEventListener("DOMContentLoaded", () => {

  // Update the copyright year automatically
  const footer = document.querySelector("footer");

  if (footer) {
    const paragraphs = footer.querySelectorAll("p");

    if (paragraphs.length > 1) {
      paragraphs[1].textContent =
        `© ${new Date().getFullYear()} Webcraft. All rights reserved.`;
    }
  }

  // Reveal feature cards when they enter the screen
  const cards = document.querySelectorAll(".feature-card");

  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.15 }
    );

    cards.forEach((card) => {
      card.classList.add("reveal");
      observer.observe(card);
    });
  }

  // Smooth scrolling for internal links
  document.querySelectorAll('a[href^="#"]').forEach((link) => {
    link.addEventListener("click", (event) => {
      const target = document.querySelector(link.getAttribute("href"));

      if (target) {
        event.preventDefault();
        target.scrollIntoView({
          behavior: "smooth",
          block: "start"
        });
      }
    });
  });

});
