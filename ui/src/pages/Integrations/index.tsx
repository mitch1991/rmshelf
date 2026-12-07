import React, {useState} from "react";
import { useSWR, mutate as mutateKeys } from "../../lib/swr";
import EmptyState from "../../components/EmptyState";
import { EmptyListArt } from "../../components/illustrations";
import {Button, Modal} from "react-bootstrap";
import {LuCalendar, LuCloud, LuFolder, LuHardDrive, LuPencil, LuPlug, LuPlus, LuServer, LuTerminal, LuTrash2, LuWebhook} from "react-icons/lu";
import { effPort } from "../../lib/ftp";
import IntegrationModal from "./IntegrationModal";
import SyncPanel from "./SyncPanel";
import apiService from "../../services/api.service";
import { toast } from "react-toastify";
import s from "./settings.module.scss";
const integrationListUrl = "integrations";

const NewIntegration = 1;
const UpdateIntegration = 2;

const PROVIDERS: Record<string, {label: string, Icon: React.ComponentType<{size?: number}>}> = {
  localfs: {label: "Directory", Icon: LuFolder},
  nextcloud: {label: "Nextcloud", Icon: LuCloud},
  webdav: {label: "WebDAV", Icon: LuServer},
  ftp: {label: "FTP", Icon: LuHardDrive},
  sftp: {label: "SFTP", Icon: LuTerminal},
  dropbox: {label: "Dropbox", Icon: LuCloud},
  webhook: {label: "Webhook", Icon: LuWebhook},
  ics: {label: "Calendar (ICS)", Icon: LuCalendar},
};

function detail(i: Record<string, string | undefined> & {Nextcloud?: {url?: string}, WebDAV?: {url?: string}, FTP?: {host?: string, port?: number, mode?: string, path?: string}, SFTP?: {host?: string, port?: number, user?: string, path?: string}}) {
  if (i.Provider === "localfs") return i.Path || "Whole root";
  if (i.Provider === "nextcloud") return i.Nextcloud?.url || "";
  if (i.Provider === "webdav") return i.WebDAV?.url || "";
  if (i.Provider === "ftp" && i.FTP) {
    const {host = "", port, mode, path} = i.FTP;
    const h = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
    const scheme = mode === "ftp" ? "ftp" : mode === "ftps-implicit" ? "ftps" : "ftpes"; // ftpes = explicit TLS
    return `${scheme}://${h}:${effPort(port, mode)}${path ? `/${path}` : ""}`;
  }
  if (i.Provider === "sftp" && i.SFTP) {
    const {host = "", port, user = "", path} = i.SFTP;
    const h = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
    return `sftp://${user}@${h}:${port || 22}${path ? `/${path}` : ""}`;
  }
  return i.Address || i.Path || i.Endpoint || (i.Accesstoken ? "Access token saved" : "");
}

const Integrations = () => {
  const { data: integrationList, error, loading, mutate: refresh } = useSWR(integrationListUrl);
  const [ state, setState ] = useState({showModal: 0, modalIntegration: null});
  const [ del, setDel ] = useState<{id: string, name: string} | null>(null);
  const [ delBusy, setDelBusy ] = useState(false);

  function openModal(index: number) {
    if (!integrationList) return;
    const integration = integrationList[index];
    setState({
      showModal: UpdateIntegration,
      modalIntegration: integration,
    });
  }
  function closeModal() {
    setState({
      showModal: 0,
      modalIntegration: null,
    });
  }

  function newIntegration() {
    setState({
      showModal: NewIntegration,
      modalIntegration: null
    });
  }

  const onSave  = () => {
    const id = state.modalIntegration?.ID;
    closeModal();
    refresh();
    if (id) mutateKeys(`integrations/${id}/sync`); // direction/paused shown by the panel
  }

  const remove = (e, id, name) => {
    e.preventDefault()
    e.stopPropagation()
    setDel({id, name})
  }

  const confirmDelete = async () => {
    setDelBusy(true)
    try{
      await apiService.deleteintegration(del.id)
      setDel(null)
      refresh()
    } catch(e){
        toast.error(e?.message || "Could not delete the integration. Try again.")
    } finally {
      setDelBusy(false)
    }
  }

  const addButton = (variant = "primary") => (
    <Button variant={variant} className={s.addBtn} onClick={newIntegration}>
      <LuPlus size={18} /> Add integration
    </Button>
  );

  const head = (
    <>
      <header className={s.head}>
        <h2>Integrations</h2>
        {integrationList?.length > 0 && addButton()}
      </header>
      <p className={s.lede}>Folders on this server that your reMarkable can open files from and send files to.</p>
    </>
  );

  if (loading) {
    return (
      <>
        {head}
        <ul className={s.list} aria-busy="true" aria-label="Loading integrations">
          {[140, 180].map((w) => (
            <li key={w} className={`${s.row} ${s.skel}`}>
              <span className={s.rowMain}><span className={s.tile} /><span className={s.text}><span style={{ width: w }} /><span style={{ width: w + 40 }} /></span></span>
            </li>
          ))}
        </ul>
      </>
    );
  }

  if (error) {
    return (
      <>
        {head}
        <div className={s.inline} role="alert">
          <span>Could not load integrations ({error.status || "network error"}).</span>
          <Button variant="secondary" size="sm" onClick={refresh}>Try again</Button>
        </div>
      </>
    );
  }

  return (
    <>
      {head}

      {!integrationList.length ? (
        <EmptyState
          icon={<EmptyListArt icon={<LuPlug size={18} />} />}
          title="No integrations yet"
          body="Add a folder on this server. Your tablet can then browse its PDFs and EPUBs and save files to it."
          action={addButton()}
        />
      ) : (
        <ul className={s.list}>
          {integrationList.map((i, index) => {
            const p = PROVIDERS[i.Provider] || {label: i.Provider, Icon: LuPlug};
            const d = detail(i);
            return (
              <li key={i.ID} className={s.row}>
                <button type="button" className={s.rowMain} onClick={() => openModal(index)}>
                  <span className={s.tile}><p.Icon size={20} /></span>
                  <span className={s.text}>
                    <span className={s.name}>{i.Name}</span>
                    <span className={s.sub}>{p.label}{d && ` · ${d}`}</span>
                  </span>
                </button>
                <div className={s.actions}>
                  <button type="button" className="btn btn-ghost btn-icon" onClick={() => openModal(index)} title="Edit" aria-label={`Edit ${i.Name}`}>
                    <LuPencil size={18} />
                  </button>
                  <button type="button" className={`btn btn-ghost btn-icon ${s.danger}`} onClick={(e) => remove(e,i.ID,i.Name)} title="Delete" aria-label={`Delete ${i.Name}`}>
                    <LuTrash2 size={18} />
                  </button>
                </div>
                {i.Provider === "nextcloud" && <SyncPanel id={i.ID} />}
              </li>
            );
          })}
        </ul>
      )}

      <Modal show={state.showModal === UpdateIntegration} onHide={closeModal} centered>
        <IntegrationModal key={state.modalIntegration?.ID} integration={state.modalIntegration} onSave={onSave} onClose={closeModal} />
      </Modal>
      <Modal show={state.showModal === NewIntegration} onHide={closeModal} centered>
        <IntegrationModal onSave={onSave} onClose={closeModal} />
      </Modal>
      <Modal show={!!del} onHide={delBusy ? undefined : () => setDel(null)} centered>
        <Modal.Header closeButton={!delBusy}>
          <Modal.Title className={s.modalTitle}>Delete integration?</Modal.Title>
        </Modal.Header>
        <Modal.Body className={s.confirmBody}>
          <p><strong>{del?.name}</strong> disappears from your tablet. The files in its folder stay on the server.</p>
        </Modal.Body>
        <Modal.Footer className={s.footer}>
          <Button variant="secondary" onClick={() => setDel(null)} disabled={delBusy}>Cancel</Button>
          <Button variant="danger" onClick={confirmDelete} disabled={delBusy} aria-busy={delBusy}>
            {delBusy ? "Deleting…" : "Delete"}
          </Button>
        </Modal.Footer>
      </Modal>
    </>
  );
};

export default Integrations;
