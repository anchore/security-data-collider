import json
import logging
import os
import shutil
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import dataclass
from glob import iglob
from itertools import batched
from typing import TYPE_CHECKING, Any

from anchore_security_data_collider.deployment import DeploymentEnvironment
from anchore_security_data_collider.providers.cve5.enriched.adp import ANCHORE_ADP
from anchore_security_data_collider.providers.cve5.enriched.config import EnrichedDatasetConfig
from anchore_security_data_collider.providers.cve5.enriched.cpe import construct_cpe_applicability_statement
from anchore_security_data_collider.providers.cve5.enriched.vuln_index_spec_file import VulnIndexSpecFileEnvelope
from anchore_security_data_collider.providers.cve5.identifier import CVEIdentifier, parse_identifier
from anchore_security_data_collider.providers.cve5.models import CNAEnrichmentFragment
from anchore_security_data_collider.utils import git_last_modification_date, timer

if TYPE_CHECKING:
    from collections.abc import Iterable
    from datetime import datetime

    from anchore_security_data_collider.identifiers.store import SecurityIdentifiersStore


@dataclass(frozen=True, slots=True)
class RendererConfig(EnrichedDatasetConfig):
    control_repo_root: str
    snapshot_repo_root: str
    vuln_index_spec_files_repo_root: str
    results_directory: str

class Renderer:
    def __init__(self, config: RendererConfig, security_identifiers: SecurityIdentifiersStore):
        self._logger = logging.getLogger("cve5-enriched-renderer")
        self._config = config
        self._enriched_data_path = os.path.join(self._config.enriched_repo_root, "data")
        self._control_data_path = os.path.join(self._config.control_repo_root, "data")
        self._snapshot_data_path = os.path.join(self._config.snapshot_repo_root, "data")
        self._results_data_path = os.path.join(self._config.results_directory, "data")
        self._security_identifiers = security_identifiers

    def _ready(self) -> bool:
        return (
            os.path.exists(self._enriched_data_path)
            and os.path.exists(self._control_data_path)
            and os.path.exists(self._snapshot_data_path)
            and self._security_identifiers.ready()
        )

    def _fetch_unreconciled_spec_file_fragment(self, cve_id: str) -> tuple[CNAEnrichmentFragment | None, datetime | None]:
        anchore_id = self._security_identifiers.lookup(cve_id)
        if not anchore_id:
            return None, None

        # TODO: check if we have a spec file for the given id and whether or not it
        # has been reconciled.  If it has not we need to render a new anchoreadp entry from
        # the spec file that will replace any existing entry
        try:
            envelope = VulnIndexSpecFileEnvelope(anchore_id=anchore_id, repo_root=self._config.vuln_index_spec_files_repo_root)
        except FileNotFoundError:
            return None, None

        if envelope:
            if envelope.spec.curator.get("needs_review", False):
                self._logger.debug(f"skipping vulnerability-index-spec-file {anchore_id!s} for {cve_id} as it is marked for review")
                return None, None

            if envelope.spec.curator.get("anchore_cve5_enriched_import_date"):
                fragment = envelope.to_cve_container_fragment(cve_id)
                if fragment:
                    return CNAEnrichmentFragment.from_json(envelope.to_cve_container_fragment(cve_id)), envelope.modified

        return None, None

    def _fetch_enriched_fragment(self, identifier: CVEIdentifier) -> tuple[CNAEnrichmentFragment | None, datetime | None]:
        # TODO: Until all existing spec files have been imported to the new dataset, we must
        # consider the existing anchore-vulnerability-index-spec-files and allow them to
        # override this if not yet marked as reconciled to the cve5-enriched dataset
        fragment, modified = self._fetch_unreconciled_spec_file_fragment(str(identifier))
        if fragment:
            self._logger.debug(f"CVE5 enrichment record for {identifier!s} has been overridden by unreconciled vulnerability-index-spec-file")
            return fragment, modified

        path = identifier.filename(self._enriched_data_path, "json")
        if not os.path.exists(path):
            return None, None

        with open(path) as f:
            data = json.load(f)

        cna = data.get("containers", {}).get("cna")
        if not cna:
            return None

        # Don't calculate modification date here as it is expensive and may go unused
        return CNAEnrichmentFragment.from_json(cna), None

    def _fetch_control_fragment(self, identifier: CVEIdentifier) -> CNAEnrichmentFragment | None:
        path = identifier.filename(self._control_data_path, "json")
        if not os.path.exists(path):
            return None

        with open(path) as f:
            data = json.load(f)

        cna = data.get("containers", {}).get("cna")
        if not cna:
            return None

        return CNAEnrichmentFragment.from_json(cna)

    def _construct_anchore_adp_section(  # noqa: C901
        self,
        control: CNAEnrichmentFragment,
        enriched: CNAEnrichmentFragment,
        identifier: CVEIdentifier,
        modified: datetime,
    ) -> dict:
        anchore = CNAEnrichmentFragment()

        cpe_applicability = None
        if control.affected != enriched.affected:
            anchore.affected = enriched.affected
            cpe_applicability = construct_cpe_applicability_statement(anchore)

        if control.title != enriched.title:
            anchore.title = enriched.title

        if control.descriptions != enriched.descriptions:
            anchore.descriptions = enriched.descriptions

        if control.references != enriched.references:
            anchore.references = enriched.references

        if control.tags != enriched.tags:
            anchore.tags = enriched.tags

        if control.rejected_reasons != enriched.rejected_reasons:
            anchore.rejected_reasons = enriched.rejected_reasons

        if control.replaced_by != enriched.replaced_by:
            anchore.replaced_by = enriched.replaced_by

        if enriched.x_anchore:
            anchore.x_anchore = enriched.x_anchore

        anchore_adp = anchore.to_json()
        if cpe_applicability:
            anchore_adp["cpeApplicability"] = cpe_applicability

        if anchore_adp:
            if not modified:
                path = identifier.filename(self._enriched_data_path, "json")
                modified = git_last_modification_date(self._config.enriched_repo_root, os.path.relpath(path, self._config.enriched_repo_root))

            anchore_adp["providerMetadata"] = deepcopy(ANCHORE_ADP)
            anchore_adp["providerMetadata"]["dateUpdated"] = modified.isoformat().replace("+00:00", "Z")
            return anchore_adp

        return None

    def _render_from_upstream_snapshot_file(self, upstream_snapshot_file_path: str) -> tuple[CVEIdentifier, Any]:
        try:
            with open(upstream_snapshot_file_path) as f:
                upstream_snapshot = json.load(f)

            cve_id = upstream_snapshot.get("cveMetadata", {}).get("cveId")
            parsed_cve_id = parse_identifier(cve_id)
            if not parsed_cve_id:
                raise ValueError(f"Unable to extract valid cve identifier from {upstream_snapshot_file_path}")

            rendered = deepcopy(upstream_snapshot)
            control = self._fetch_control_fragment(parsed_cve_id)
            enriched, modified = self._fetch_enriched_fragment(parsed_cve_id)

            if not control or not enriched or control == enriched:
                pass
            else:
                anchore_adp = self._construct_anchore_adp_section(control, enriched, parsed_cve_id, modified)
                if anchore_adp:
                    if "adp" in rendered["containers"]:
                        rendered["containers"]["adp"].append(anchore_adp)
                    else:
                        rendered["containers"]["adp"] = [anchore_adp]

            return parsed_cve_id, rendered
        except Exception as ex:
            self._logger.error(f"unable to render CVE5 document for {upstream_snapshot_file_path}")
            raise ex

    def _prepare_results_directory(self):
        if not os.path.exists(self._results_data_path):
            os.makedirs(self._results_data_path)
        else:
            shutil.rmtree(self._results_data_path)

    def _render_file(self, file: str):
        self._logger.trace(f"start rendering {file}")
        parsed_cve_id, rendered = self._render_from_upstream_snapshot_file(file)
        output_path = parsed_cve_id.filename(self._results_data_path, "json")
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w") as f:
            json.dump(rendered, f, ensure_ascii=False, indent=2, sort_keys=True)
        self._logger.trace(f"finish rendering {file}")

    def _render_file_batch(self, files: Iterable[str]):
        for file in files:
            self._render_file(file)

    def render(self):
        # TODO: eventually move from using development env here, but currently this dataset is only published to dev
        # Needs to be moved to the same S3 bucket as this rendered dataset.
        self._security_identifiers.fetch(environment=DeploymentEnvironment.DEVELOPMENT)

        if not self._ready():
            raise ValueError("Input data is not ready")

        self._prepare_results_directory()

        with timer("rendering Anchore enriched CVE5 files"), ThreadPoolExecutor() as executor:
            for files in batched(iglob(os.path.join(self._snapshot_data_path, "**/CVE-*.json"), recursive=True), n=50, strict=False):
                executor.submit(self._render_file_batch, files)

        executor.shutdown(wait=True, cancel_futures=False)
