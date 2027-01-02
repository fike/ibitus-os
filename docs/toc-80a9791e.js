// Populate the sidebar
//
// This is a script, and not included directly in the page, to control the total size of the book.
// The TOC contains an entry for each page, so if each page includes a copy of the TOC,
// the total size of the page becomes O(n**2).
class MDBookSidebarScrollbox extends HTMLElement {
    constructor() {
        super();
    }
    connectedCallback() {
        this.innerHTML = '<ol class="chapter"><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="index.html">Documentation Hub</a></span></li><li class="chapter-item expanded "><li class="part-title">Tutorials</li></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="tutorials/ibitusos-in-5-minutes.html"><strong aria-hidden="true">1.</strong> Start Here: IbitusOS in 5 Minutes</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="tutorials/quickstart-poc1.html"><strong aria-hidden="true">2.</strong> Quickstart: Boot IbitusOS PoC-1 in QEMU/KVM</a></span></li><li class="chapter-item expanded "><li class="part-title">How-To Guides</li></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="how-to/day2-node-operations.html"><strong aria-hidden="true">3.</strong> Day-2 Node Operations (v0.3.0)</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="how-to/day0-dr-and-reset-runbooks.html"><strong aria-hidden="true">4.</strong> Day-0, A/B Rollback, LUKS2 DR &amp; ResetNode Runbooks</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="how-to/cedar-spiffe-authorization.html"><strong aria-hidden="true">5.</strong> PQ-mTLS &amp; Cedar Default-Deny Authorization</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="how-to/pki-bootstrap-and-svid-recovery.html"><strong aria-hidden="true">6.</strong> Production PKI Bootstrap &amp; Offline SVID Recovery</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="how-to/reproducible-uki-erofs-images.html"><strong aria-hidden="true">7.</strong> Reproducible UKI, EROFS &amp; dm-verity Images</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="how-to/verification-mutation-and-fuzzing.html"><strong aria-hidden="true">8.</strong> Mutation Testing, Fuzzing &amp; Security Gates</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="how-to/external-orchestrators-boasaba.html"><strong aria-hidden="true">9.</strong> External Orchestrators via Boasaba</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="how-to/open-source-release-and-governance.html"><strong aria-hidden="true">10.</strong> OSS Governance &amp; Public Repo Launch</a></span></li><li class="chapter-item expanded "><li class="part-title">Reference</li></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="reference/cli-and-daemons.html"><strong aria-hidden="true">11.</strong> CLI, PID 1 &amp; All 7 System Cotes</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="reference/contracts-quatiara.html"><strong aria-hidden="true">12.</strong> Quatiara Contracts, WIT, Cedar &amp; Tecus WAL</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="reference/taxonomy-and-repositories.html"><strong aria-hidden="true">13.</strong> Repository Topology &amp; Tupi Taxonomy</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="reference/poc-gates-and-status.html"><strong aria-hidden="true">14.</strong> PoC Gates &amp; Measured Status</a></span></li><li class="chapter-item expanded "><li class="part-title">Explanation &amp; Security</li></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="explanation/concepts-and-glossary.html"><strong aria-hidden="true">15.</strong> Core Concepts &amp; Glossary</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="explanation/lifecycle-trust-and-operations-model.html"><strong aria-hidden="true">16.</strong> Lifecycle, Trust Chain &amp; Operations Model</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="explanation/components-deep-dive.html"><strong aria-hidden="true">17.</strong> Component Architecture: What Each Component Does</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="explanation/architecture-and-two-horizons.html"><strong aria-hidden="true">18.</strong> Architecture &amp; Two-Horizon Evolution</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="explanation/horizon-2-framekernel.html"><strong aria-hidden="true">19.</strong> Horizon 2: Rust Framekernel Evolution</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="explanation/benchmarks-and-precedents.html"><strong aria-hidden="true">20.</strong> Empirical Precedents &amp; Benchmarks</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="explanation/roadmap.html"><strong aria-hidden="true">21.</strong> Phased Engineering Roadmap</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="security/assurance-case.html"><strong aria-hidden="true">22.</strong> Security Assurance Case</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="security/threat-model.html"><strong aria-hidden="true">23.</strong> STRIDE Threat Model &amp; Root Elimination</a></span></li><li class="chapter-item expanded "><li class="part-title">Architecture Decision Records</li></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="adr/index.html"><strong aria-hidden="true">24.</strong> ADR Index (ADR-0001 to ADR-0008)</a></span></li><li class="chapter-item expanded "><span class="chapter-link-wrapper"><a href="adr/ADR-0007-static-website-mdbook-and-tech-writer.html"><strong aria-hidden="true">25.</strong> ADR-0007: Static Website, mdBook &amp; Tech Writer</a></span></li></ol>';
        // Set the current, active page, and reveal it if it's hidden
        let current_page = document.location.href.toString().split('#')[0].split('?')[0];
        if (current_page.endsWith('/')) {
            current_page += 'index.html';
        }
        const links = Array.prototype.slice.call(this.querySelectorAll('a'));
        const l = links.length;
        for (let i = 0; i < l; ++i) {
            const link = links[i];
            const href = link.getAttribute('href');
            if (href && !href.startsWith('#') && !/^(?:[a-z+]+:)?\/\//.test(href)) {
                link.href = path_to_root + href;
            }
            // The 'index' page is supposed to alias the first chapter in the book.
            // Check both with and without the '.html' suffix to be robust against pretty URLs
            if (link.href.replace(/\.html$/, '') === current_page.replace(/\.html$/, '')
                || i === 0
                && path_to_root === ''
                && current_page.endsWith('/index.html')) {
                link.classList.add('active');
                let parent = link.parentElement;
                while (parent) {
                    if (parent.tagName === 'LI' && parent.classList.contains('chapter-item')) {
                        parent.classList.add('expanded');
                    }
                    parent = parent.parentElement;
                }
            }
        }
        // Track and set sidebar scroll position
        this.addEventListener('click', e => {
            if (e.target.tagName === 'A') {
                const clientRect = e.target.getBoundingClientRect();
                const sidebarRect = this.getBoundingClientRect();
                sessionStorage.setItem('sidebar-scroll-offset', clientRect.top - sidebarRect.top);
            }
        }, { passive: true });
        const sidebarScrollOffset = sessionStorage.getItem('sidebar-scroll-offset');
        sessionStorage.removeItem('sidebar-scroll-offset');
        if (sidebarScrollOffset !== null) {
            // preserve sidebar scroll position when navigating via links within sidebar
            const activeSection = this.querySelector('.active');
            if (activeSection) {
                const clientRect = activeSection.getBoundingClientRect();
                const sidebarRect = this.getBoundingClientRect();
                const currentOffset = clientRect.top - sidebarRect.top;
                this.scrollTop += currentOffset - parseFloat(sidebarScrollOffset);
            }
        } else {
            // scroll sidebar to current active section when navigating via
            // 'next/previous chapter' buttons
            const activeSection = document.querySelector('#mdbook-sidebar .active');
            if (activeSection) {
                activeSection.scrollIntoView({ block: 'center' });
            }
        }
        // Toggle buttons
        const sidebarAnchorToggles = document.querySelectorAll('.chapter-fold-toggle');
        function toggleSection(ev) {
            ev.currentTarget.parentElement.parentElement.classList.toggle('expanded');
        }
        Array.from(sidebarAnchorToggles).forEach(el => {
            el.addEventListener('click', toggleSection);
        });
    }
}
window.customElements.define('mdbook-sidebar-scrollbox', MDBookSidebarScrollbox);

