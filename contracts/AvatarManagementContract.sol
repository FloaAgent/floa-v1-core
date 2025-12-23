// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

/**
 * @title AvatarManagementContract
 * @dev Avatar management contract using EIP-712 standard signatures
 */
contract AvatarManagementContract is Ownable, EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;

    address public tokenA;

    // Signature verification address
    address public signerAddress;

    // Prevent signature replay attacks (managed per user)
    mapping(address => mapping(uint256 => bool)) public userNonces;

    // EIP-712 type hashes
    bytes32 private constant CERTIFY_AVATAR_TYPEHASH =
        keccak256(
            "CertifyAvatar(address user,uint256 amount,uint256 avatarId,uint256 nonce)"
        );

    bytes32 private constant RENAME_AVATAR_TYPEHASH =
        keccak256(
            "RenameAvatar(address user,uint256 amount,uint256 avatarId,string newName,uint256 nonce)"
        );

    bytes32 private constant CHANGE_VOICE_MODEL_TYPEHASH =
        keccak256(
            "ChangeVoiceModel(address user,uint256 amount,uint256 avatarId,string newModelName,uint256 nonce)"
        );

    bytes32 private constant DELETE_SLOT_TYPEHASH =
        keccak256(
            "DeleteSlot(address user,uint256 amount,uint256 avatarId,uint256 slotId,uint256 nonce)"
        );

    event AvatarCertified(
        address indexed user,
        address indexed token,
        uint256 amount,
        uint256 avatarId
    );
    event AvatarRenamed(
        address indexed user,
        address indexed token,
        uint256 amount,
        uint256 avatarId,
        string newName
    );
    event VoiceModelChanged(
        address indexed user,
        address indexed token,
        uint256 amount,
        uint256 avatarId,
        string newModelName
    );
    event SlotDeleted(
        address indexed user,
        address indexed token,
        uint256 amount,
        uint256 avatarId,
        uint256 slotId
    );
    event TokenAChanged(address indexed oldToken, address indexed newToken);
    event AdminWithdrawToken(
        address indexed token,
        address indexed to,
        uint256 amount
    );
    event SignerAddressChanged(
        address indexed oldSigner,
        address indexed newSigner
    );

    error InvalidAmount();
    error InvalidAddress();
    error InvalidId();
    error InvalidName();
    error InvalidSignature();
    error NonceAlreadyUsed();

    constructor(
        address initialTokenA,
        address initialSigner
    ) Ownable(msg.sender) EIP712("AvatarManagementContract", "1") {
        if (initialTokenA == address(0)) revert InvalidAddress();
        if (initialSigner == address(0)) revert InvalidAddress();
        tokenA = initialTokenA;
        signerAddress = initialSigner;
    }

    function _transferTokenA(uint256 amount) private returns (uint256) {
        IERC20 token = IERC20(tokenA);
        uint256 balanceBefore = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        return token.balanceOf(address(this)) - balanceBefore;
    }

    /**
     * @dev Verify avatar certification signature (EIP-712)
     * @param user User address
     * @param amount Token amount
     * @param avatarId Avatar ID
     * @param nonce Anti-replay nonce
     * @param signature Signature
     */
    function _verifyCertifySignature(
        address user,
        uint256 amount,
        uint256 avatarId,
        uint256 nonce,
        bytes memory signature
    ) private {
        if (userNonces[user][nonce]) revert NonceAlreadyUsed();

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    CERTIFY_AVATAR_TYPEHASH,
                    user,
                    amount,
                    avatarId,
                    nonce
                )
            )
        );

        if (ECDSA.recover(digest, signature) != signerAddress) {
            revert InvalidSignature();
        }

        userNonces[user][nonce] = true;
    }

    /**
     * @dev Verify avatar rename signature (EIP-712)
     * @param user User address
     * @param amount Token amount
     * @param avatarId Avatar ID
     * @param newName New name
     * @param nonce Anti-replay nonce
     * @param signature Signature
     */
    function _verifyRenameSignature(
        address user,
        uint256 amount,
        uint256 avatarId,
        string memory newName,
        uint256 nonce,
        bytes memory signature
    ) private {
        if (userNonces[user][nonce]) revert NonceAlreadyUsed();

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    RENAME_AVATAR_TYPEHASH,
                    user,
                    amount,
                    avatarId,
                    keccak256(bytes(newName)),
                    nonce
                )
            )
        );

        if (ECDSA.recover(digest, signature) != signerAddress) {
            revert InvalidSignature();
        }

        userNonces[user][nonce] = true;
    }

    /**
     * @dev Verify voice model change signature (EIP-712)
     * @param user User address
     * @param amount Token amount
     * @param avatarId Avatar ID
     * @param newModelName New model name
     * @param nonce Anti-replay nonce
     * @param signature Signature
     */
    function _verifyChangeVoiceModelSignature(
        address user,
        uint256 amount,
        uint256 avatarId,
        string memory newModelName,
        uint256 nonce,
        bytes memory signature
    ) private {
        if (userNonces[user][nonce]) revert NonceAlreadyUsed();

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    CHANGE_VOICE_MODEL_TYPEHASH,
                    user,
                    amount,
                    avatarId,
                    keccak256(bytes(newModelName)),
                    nonce
                )
            )
        );

        if (ECDSA.recover(digest, signature) != signerAddress) {
            revert InvalidSignature();
        }

        userNonces[user][nonce] = true;
    }

    /**
     * @dev Verify avatar slot deletion signature (EIP-712)
     * @param user User address
     * @param amount Token amount
     * @param avatarId Avatar ID
     * @param slotId Slot ID
     * @param nonce Anti-replay nonce
     * @param signature Signature
     */
    function _verifyDeleteSlotSignature(
        address user,
        uint256 amount,
        uint256 avatarId,
        uint256 slotId,
        uint256 nonce,
        bytes memory signature
    ) private {
        if (userNonces[user][nonce]) revert NonceAlreadyUsed();

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    DELETE_SLOT_TYPEHASH,
                    user,
                    amount,
                    avatarId,
                    slotId,
                    nonce
                )
            )
        );

        if (ECDSA.recover(digest, signature) != signerAddress) {
            revert InvalidSignature();
        }

        userNonces[user][nonce] = true;
    }

    /**
     * @dev Certify avatar
     * @param amount Token amount
     * @param avatarId Avatar ID
     * @param nonce Anti-replay nonce
     * @param signature Signature
     */
    function certifyAvatar(
        uint256 amount,
        uint256 avatarId,
        uint256 nonce,
        bytes memory signature
    ) external nonReentrant {
        if (amount == 0) revert InvalidAmount();
        if (avatarId == 0) revert InvalidId();

        // Verify signature
        _verifyCertifySignature(
            msg.sender,
            amount,
            avatarId,
            nonce,
            signature
        );

        uint256 actualAmount = _transferTokenA(amount);
        emit AvatarCertified(msg.sender, tokenA, actualAmount, avatarId);
    }

    /**
     * @dev Rename avatar
     * @param amount Token amount
     * @param avatarId Avatar ID
     * @param newName New name
     * @param nonce Anti-replay nonce
     * @param signature Signature
     */
    function renameAvatar(
        uint256 amount,
        uint256 avatarId,
        string memory newName,
        uint256 nonce,
        bytes memory signature
    ) external nonReentrant {
        if (amount == 0) revert InvalidAmount();
        if (avatarId == 0) revert InvalidId();
        if (bytes(newName).length == 0) revert InvalidName();

        // Verify signature
        _verifyRenameSignature(
            msg.sender,
            amount,
            avatarId,
            newName,
            nonce,
            signature
        );

        uint256 actualAmount = _transferTokenA(amount);
        emit AvatarRenamed(
            msg.sender,
            tokenA,
            actualAmount,
            avatarId,
            newName
        );
    }

    /**
     * @dev Change avatar voice model
     * @param amount Token amount
     * @param avatarId Avatar ID
     * @param newModelName New model name
     * @param nonce Anti-replay nonce
     * @param signature Signature
     */
    function changeVoiceModel(
        uint256 amount,
        uint256 avatarId,
        string memory newModelName,
        uint256 nonce,
        bytes memory signature
    ) external nonReentrant {
        if (amount == 0) revert InvalidAmount();
        if (avatarId == 0) revert InvalidId();
        if (bytes(newModelName).length == 0) revert InvalidName();

        // Verify signature
        _verifyChangeVoiceModelSignature(
            msg.sender,
            amount,
            avatarId,
            newModelName,
            nonce,
            signature
        );

        uint256 actualAmount = _transferTokenA(amount);
        emit VoiceModelChanged(
            msg.sender,
            tokenA,
            actualAmount,
            avatarId,
            newModelName
        );
    }

    /**
     * @dev Delete avatar slot
     * @param amount Token amount
     * @param avatarId Avatar ID
     * @param slotId Slot ID
     * @param nonce Anti-replay nonce
     * @param signature Signature
     */
    function deleteSlot(
        uint256 amount,
        uint256 avatarId,
        uint256 slotId,
        uint256 nonce,
        bytes memory signature
    ) external nonReentrant {
        if (amount == 0) revert InvalidAmount();
        if (avatarId == 0 || slotId == 0) revert InvalidId();

        // Verify signature
        _verifyDeleteSlotSignature(
            msg.sender,
            amount,
            avatarId,
            slotId,
            nonce,
            signature
        );

        uint256 actualAmount = _transferTokenA(amount);
        emit SlotDeleted(
            msg.sender,
            tokenA,
            actualAmount,
            avatarId,
            slotId
        );
    }

    function adminWithdrawToken(
        address token,
        address to,
        uint256 amount
    ) external onlyOwner nonReentrant {
        if (token == address(0) || to == address(0)) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();
        IERC20(token).safeTransfer(to, amount);
        emit AdminWithdrawToken(token, to, amount);
    }

    function setTokenA(address newTokenA) external onlyOwner {
        if (newTokenA == address(0)) revert InvalidAddress();
        emit TokenAChanged(tokenA, newTokenA);
        tokenA = newTokenA;
    }

    function setSignerAddress(address newSigner) external onlyOwner {
        if (newSigner == address(0)) revert InvalidAddress();
        emit SignerAddressChanged(signerAddress, newSigner);
        signerAddress = newSigner;
    }

    function getAdmin() external view returns (address) {
        return owner();
    }

    function getTokenBalance(address token) external view returns (uint256) {
        return IERC20(token).balanceOf(address(this));
    }

    function isNonceUsed(
        address user,
        uint256 nonce
    ) external view returns (bool) {
        return userNonces[user][nonce];
    }
}
