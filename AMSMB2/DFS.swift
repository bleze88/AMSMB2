//
//  DFS.swift
//  AMSMB2
//
//  Patch MCFiles (https://github.com/bleze88/MCFiles) : ajoute l'envoi d'une requête DFS
//  ([MS-DFSC] "Distributed File System (DFS): Referral Protocol"), que la bibliothèque officielle
//  n'expose pas. Ce fichier se limite à envoyer la requête brute et renvoyer la réponse brute ;
//  l'interprétation du contenu (format des entrées de renvoi, mise en cache, reconnexion au
//  serveur cible) reste côté app, pour garder ce correctif aussi petit que possible à chaque
//  réapplication sur une nouvelle version officielle d'AMSMB2.
//

import Foundation
import SMB2
import SMB2.Raw

/// Identifiant de fichier spécial utilisé par les requêtes IOCTL qui ne portent pas sur un
/// fichier ouvert (ex. FSCTL_DFS_GET_REFERRALS) : voir [MS-SMB2] §2.2.31 "SMB2_FILE_ID_NO_HANDLE"
/// (16 octets à 0xFF).
private let noHandleFileID: uuid_t = (
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
)

/// Réponse brute d'un FSCTL, sans interprétation (voir `DecodableResponse` dans Fsctl.swift pour
/// le décodage générique du `smb2_ioctl_reply`).
private struct RawIOCtlResponse: DecodableResponse {
    let data: Data
    init(data: Data) { self.data = data }
}

extension SMB2Client {
    /// Envoie une requête FSCTL_DFS_GET_REFERRALS ([MS-DFSC] §2.2.1 REQ_GET_DFS_REFERRAL) pour
    /// `path` (ex. `\domaine.local\partage\sous-dossier`, sans le double antislash initial) et
    /// renvoie la réponse brute ([MS-DFSC] §2.2.2 RESP_GET_DFS_REFERRAL), à décoder par
    /// l'appelant. Ne nécessite pas de fichier ouvert au préalable.
    func dfsGetReferral(path: String, maxReferralLevel: UInt16 = 4) throws -> Data {
        var request = Data()
        withUnsafeBytes(of: maxReferralLevel.littleEndian) { request.append(contentsOf: $0) }
        guard let pathData = (path + "\0").data(using: .utf16LittleEndian) else {
            throw POSIXError(.EINVAL, description: "Chemin DFS invalide.")
        }
        request.append(pathData)

        var inputBuffer = [UInt8](request)
        return try inputBuffer.withUnsafeMutableBytes { buf -> Data in
            var req = smb2_ioctl_request(
                ctl_code: IOCtl.Command.dfsGetReferrals.rawValue,
                file_id: noHandleFileID,
                input_offset: 0, input_count: .init(buf.count),
                max_input_response: 0,
                output_offset: 0, output_count: UInt32(maximumTransactionSize),
                max_output_response: 65535,
                flags: .init(SMB2_0_IOCTL_IS_FSCTL),
                input: buf.baseAddress
            )
            let response: RawIOCtlResponse = try async_await_pdu(dataHandler: RawIOCtlResponse.init) {
                context, cbPtr -> UnsafeMutablePointer<smb2_pdu>? in
                smb2_cmd_ioctl_async(context, &req, SMB2Client.generic_handler, cbPtr)
            }.data
            return response.data
        }
    }
}

extension SMB2Manager {
    /// Résout un chemin via DFS ([MS-DFSC]) sur la connexion déjà établie (après `connectShare`)
    /// et renvoie la réponse brute de FSCTL_DFS_GET_REFERRALS, à interpréter par l'appelant.
    ///
    /// - Parameter path: chemin complet à résoudre, ex. `\domaine.local\partage\sous-dossier`.
    public func dfsReferral(
        forPath path: String,
        completionHandler: @Sendable @escaping (_ result: Result<Data, any Error>) -> Void
    ) {
        with(completionHandler: completionHandler) { client in
            try client.dfsGetReferral(path: path)
        }
    }

    /// Variante `async` de `dfsReferral(forPath:completionHandler:)`.
    public func dfsReferral(forPath path: String) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            dfsReferral(forPath: path, completionHandler: asyncHandler(continuation))
        }
    }
}
