/**
 * The shell is dark only. Upstream components key their dark styling on a `dark` class on the
 * root element, so it is set here, before anything renders. It is set from script rather than
 * in index.html because the release validator pins the exact `<html lang="en">` tag; the theme
 * variables themselves do not depend on the class, so the first paint is already dark.
 */
document.documentElement.classList.add("dark");
