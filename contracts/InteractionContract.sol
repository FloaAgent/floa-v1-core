// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

/**
 * @title InteractionContract
 * @dev Interaction contract using EIP-712 standard signatures (without expiration time)
 */
contract InteractionContract is Ownable, EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;

    address public tokenA;

    address public constant BURN_ADDRESS =
        0x000000000000000000000000000000000000dEaD;
    uint256 public trainingTicketBurnPercentage = 9000; // 90%
    uint256 public trainingTicketReferralPercentage = 500; // 5%
    uint256 public constant PERCENTAGE_BASE = 10000;

    // Address for signature verification
    address public signerAddress;

    // Used to prevent signature replay attacks (managed per user)
    mapping(address => mapping(uint256 => bool)) public userNonces;

    // EIP-712 type hash
    bytes32 private constant BASIC_ACTION_TYPEHASH =
        keccak256(
            "BasicAction(address user,uint256 amount,uint256 level,uint256 nonce)"
        );

    bytes32 private constant TRAINING_TICKET_TYPEHASH =
        keccak256(
            "TrainingTicket(address user,uint256 amount,uint256 level,address referrer,uint256 nonce)"
        );

    bytes32 private constant SLOT_ACTION_TYPEHASH =
        keccak256(
            "SlotAction(address user,uint256 amount,uint256 level,uint256 avatarId,uint256 slotCount,uint256 nonce)"
        );

    bytes32 private constant VIDEO_ACTION_TYPEHASH =
        keccak256(
            "VideoAction(address user,uint256 amount,uint256 slotId,uint256 avatarId,uint256 nonce)"
        );

    bytes32 private constant CHAT_VIDEO_ACTION_TYPEHASH =
        keccak256(
            "ChatVideoAction(address user,uint256 amount,uint256 recordId,uint256 avatarId,uint256 nonce)"
        );

    event TrainingTicketPurchased(
        address indexed user,
        address indexed token,
        uint256 amount,
        uint256 level,
        address indexed referrer,
        uint256 burnedAmount,
        uint256 referralAmount
    );
    event AvatarCreated(
        address indexed user,
        address indexed token,
        uint256 amount,
        uint256 level,
        uint256 avatarId
    );
    event AvatarUpgraded(
        address indexed user,
        address indexed token,
        uint256 amount,
        uint256 level,
        uint256 avatarId
    );
    event SlotAdded(
        address indexed user,
        address indexed token,
        uint256 amount,
        uint256 level,
        uint256 avatarId,
        uint256 slotCount
    );
    event VideoGenerated(
        address indexed user,
        uint256 amount,
        uint256 slotId,
        uint256 avatarId
    );
    event ChatVideoGenerated(
        address indexed user,
        uint256 amount,
        uint256 recordId,
        uint256 avatarId
    );
    event TokenAChanged(address indexed oldToken, address indexed newToken);
    event ConfigChanged();
    event AdminWithdrawToken(
        address indexed token,
        address indexed to,
        uint256 amount
    );
    event AdminWithdrawNative(address indexed to, uint256 amount);
    event SignerAddressChanged(
        address indexed oldSigner,
        address indexed newSigner
    );

    error InvalidAmount();
    error InvalidAddress();
    error InvalidLevel();
    error InvalidId();
    error InvalidPercentage();
    error InvalidSignature();
    error NonceAlreadyUsed();

    constructor(
        address initialTokenA,
        address initialSigner
    ) Ownable(msg.sender) EIP712("InteractionContract", "1") {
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
     * @dev Verify basic operation signature (EIP-712)
     * @param user User address
     * @param amount Amount
     * @param level Level
     * @param nonce Anti-replay nonce
     * @param signature Signature
     */
    function _verifyBasicSignature(
        address user,
        uint256 amount,
        uint256 level,
        uint256 nonce,
        bytes memory signature
    ) private {
        if (userNonces[user][nonce]) revert NonceAlreadyUsed();

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(BASIC_ACTION_TYPEHASH, user, amount, level, nonce)
            )
        );

        if (ECDSA.recover(digest, signature) != signerAddress) {
            revert InvalidSignature();
        }

        userNonces[user][nonce] = true;
    }

    /**
     * @dev Verify training ticket purchase signature (EIP-712), including referrer parameter
     * @param user User address
     * @param amount Amount
     * @param level Level
     * @param referrer Referrer address
     * @param nonce Anti-replay nonce
     * @param signature Signature
     */
    function _verifyTrainingTicketSignature(
        address user,
        uint256 amount,
        uint256 level,
        address referrer,
        uint256 nonce,
        bytes memory signature
    ) private {
        if (userNonces[user][nonce]) revert NonceAlreadyUsed();

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    TRAINING_TICKET_TYPEHASH,
                    user,
                    amount,
                    level,
                    referrer,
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
     * @dev Verify slot operation signature (EIP-712)
     */
    function _verifySlotSignature(
        address user,
        uint256 amount,
        uint256 level,
        uint256 avatarId,
        uint256 slotCount,
        uint256 nonce,
        bytes memory signature
    ) private {
        if (userNonces[user][nonce]) revert NonceAlreadyUsed();

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    SLOT_ACTION_TYPEHASH,
                    user,
                    amount,
                    level,
                    avatarId,
                    slotCount,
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
     * @dev Verify video generation signature (EIP-712)
     */
    function _verifyVideoSignature(
        address user,
        uint256 amount,
        uint256 slotId,
        uint256 avatarId,
        uint256 nonce,
        bytes memory signature
    ) private {
        if (userNonces[user][nonce]) revert NonceAlreadyUsed();

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    VIDEO_ACTION_TYPEHASH,
                    user,
                    amount,
                    slotId,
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
     * @dev Verify chat video generation signature (EIP-712)
     */
    function _verifyChatVideoSignature(
        address user,
        uint256 amount,
        uint256 recordId,
        uint256 avatarId,
        uint256 nonce,
        bytes memory signature
    ) private {
        if (userNonces[user][nonce]) revert NonceAlreadyUsed();

        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    CHAT_VIDEO_ACTION_TYPEHASH,
                    user,
                    amount,
                    recordId,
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

    function buyTrainingTicket(
        uint256 amount,
        uint256 level,
        address referrer,
        uint256 nonce,
        bytes memory signature
    ) external nonReentrant {
        if (amount == 0) revert InvalidAmount();
        if (level == 0) revert InvalidLevel();

        // Verify signature (including referrer parameter)
        _verifyTrainingTicketSignature(
            msg.sender,
            amount,
            level,
            referrer,
            nonce,
            signature
        );

        uint256 actualAmount = _transferTokenA(amount);
        uint256 baseBurnAmount = (actualAmount * trainingTicketBurnPercentage) /
            PERCENTAGE_BASE;
        uint256 referralAmount = (actualAmount *
            trainingTicketReferralPercentage) / PERCENTAGE_BASE;

        // If there is no valid referrer, also transfer referral rewards to burn address
        bool hasValidReferrer = referrer != address(0) &&
            referrer != msg.sender;
        uint256 totalBurnedAmount = hasValidReferrer
            ? baseBurnAmount
            : baseBurnAmount + referralAmount;
        uint256 actualReferralAmount = hasValidReferrer ? referralAmount : 0;

        IERC20 token = IERC20(tokenA);
        if (totalBurnedAmount > 0)
            token.safeTransfer(BURN_ADDRESS, totalBurnedAmount);
        if (actualReferralAmount > 0)
            token.safeTransfer(referrer, actualReferralAmount);

        emit TrainingTicketPurchased(
            msg.sender,
            tokenA,
            actualAmount,
            level,
            referrer,
            totalBurnedAmount,
            actualReferralAmount
        );
    }

    function createAvatar(
        uint256 amount,
        uint256 level,
        uint256 avatarId,
        uint256 nonce,
        bytes memory signature
    ) external nonReentrant {
        if (amount == 0) revert InvalidAmount();
        if (level == 0) revert InvalidLevel();
        if (avatarId == 0) revert InvalidId();

        // Verify signature
        _verifyBasicSignature(msg.sender, amount, level, nonce, signature);

        uint256 actualAmount = _transferTokenA(amount);
        emit AvatarCreated(msg.sender, tokenA, actualAmount, level, avatarId);
    }

    function upgradeAvatar(
        uint256 amount,
        uint256 level,
        uint256 avatarId,
        uint256 nonce,
        bytes memory signature
    ) external nonReentrant {
        if (amount == 0) revert InvalidAmount();
        if (level == 0) revert InvalidLevel();
        if (avatarId == 0) revert InvalidId();

        // Verify signature
        _verifyBasicSignature(msg.sender, amount, level, nonce, signature);

        uint256 actualAmount = _transferTokenA(amount);
        emit AvatarUpgraded(msg.sender, tokenA, actualAmount, level, avatarId);
    }

    function addSlot(
        uint256 amount,
        uint256 level,
        uint256 avatarId,
        uint256 slotCount,
        uint256 nonce,
        bytes memory signature
    ) external nonReentrant {
        if (amount == 0) revert InvalidAmount();
        if (level == 0) revert InvalidLevel();
        if (avatarId == 0 || slotCount == 0) revert InvalidId();

        // Verify signature
        _verifySlotSignature(
            msg.sender,
            amount,
            level,
            avatarId,
            slotCount,
            nonce,
            signature
        );

        uint256 actualAmount = _transferTokenA(amount);
        emit SlotAdded(
            msg.sender,
            tokenA,
            actualAmount,
            level,
            avatarId,
            slotCount
        );
    }

    function generateVideo(
        uint256 slotId,
        uint256 avatarId,
        uint256 nonce,
        bytes memory signature
    ) external payable nonReentrant {
        if (msg.value == 0) revert InvalidAmount();
        if (slotId == 0 || avatarId == 0) revert InvalidId();

        // Verify signature
        _verifyVideoSignature(
            msg.sender,
            msg.value,
            slotId,
            avatarId,
            nonce,
            signature
        );

        emit VideoGenerated(msg.sender, msg.value, slotId, avatarId);
    }

    function generateChatVideo(
        uint256 recordId,
        uint256 avatarId,
        uint256 nonce,
        bytes memory signature
    ) external payable nonReentrant {
        if (msg.value == 0) revert InvalidAmount();
        if (recordId == 0 || avatarId == 0) revert InvalidId();

        // Verify signature
        _verifyChatVideoSignature(
            msg.sender,
            msg.value,
            recordId,
            avatarId,
            nonce,
            signature
        );

        emit ChatVideoGenerated(msg.sender, msg.value, recordId, avatarId);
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

    function adminWithdrawNative(
        address payable to,
        uint256 amount
    ) external onlyOwner nonReentrant {
        if (to == address(0)) revert InvalidAddress();
        if (amount == 0 || address(this).balance < amount)
            revert InvalidAmount();
        (bool success, ) = to.call{value: amount}("");
        require(success, "Native transfer failed");
        emit AdminWithdrawNative(to, amount);
    }

    function setTokenA(address newTokenA) external onlyOwner {
        if (newTokenA == address(0)) revert InvalidAddress();
        emit TokenAChanged(tokenA, newTokenA);
        tokenA = newTokenA;
    }

    function setTrainingTicketBurnPercentage(
        uint256 newPercentage
    ) external onlyOwner {
        if (newPercentage > PERCENTAGE_BASE) revert InvalidPercentage();
        trainingTicketBurnPercentage = newPercentage;
        emit ConfigChanged();
    }

    function setTrainingTicketReferralPercentage(
        uint256 newPercentage
    ) external onlyOwner {
        if (newPercentage > PERCENTAGE_BASE) revert InvalidPercentage();
        trainingTicketReferralPercentage = newPercentage;
        emit ConfigChanged();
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

    function getNativeBalance() external view returns (uint256) {
        return address(this).balance;
    }

    function isNonceUsed(
        address user,
        uint256 nonce
    ) external view returns (bool) {
        return userNonces[user][nonce];
    }

    receive() external payable {}
}
