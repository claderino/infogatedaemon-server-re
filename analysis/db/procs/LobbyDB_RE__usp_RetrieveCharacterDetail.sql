-- Source: LobbyDB_RE.dbo.usp_RetrieveCharacterDetail (OBJECT_DEFINITION, read-only export)
-- ===========================================================
-- Title		:	usp_RetrieveCharacterDetail
-- Author		:	??? / Chang-yong Lee (sibukano@ncsoft.com)
-- Create date	:	2013-06-27
-- Description	:	
-- ===========================================================
CREATE PROCEDURE dbo.usp_RetrieveCharacterDetail
(
	@PCID			BIGINT,
	@CharacterName	NVARCHAR(32)
)
AS
BEGIN
	SET NOCOUNT, XACT_ABORT ON;
	
	DECLARE	@INIT_TRANCOUNT		INT	= @@TRANCOUNT,
			-- Error Code
			@ERR_SUCCESS		INT = 0,
			@ERR_FAILURE		INT = 1;
	
	BEGIN TRY
		-- Transaction validity check
		IF	(@@NESTLEVEL = 1 AND @INIT_TRANCOUNT > 0)
			RAISERROR(N'invalid initial transaction, init trancount:%d', 16, @ERR_FAILURE, @INIT_TRANCOUNT);
		
		-- Parameter validity check
		IF	(		(@PCID			IS NULL		AND	@CharacterName IS NULL)
				OR	(@PCID			IS NOT NULL	AND @CharacterName IS NOT NULL)
				OR	(@PCID			IS NOT NULL	AND	@PCID <= 0)
				OR	(@CharacterName	IS NOT NULL	AND	@CharacterName = N'')	)
			RAISERROR(N'invalid parameter, pcId:0x%I64X, characterName:%s', 16, @ERR_FAILURE, @PCID, @CharacterName);
		
		BEGIN
			IF	(@PCID > 0)	BEGIN
				SELECT	[Character].PCID,
						[Character].WorldId,
						[Character].[Level],
						CharacterData.ShowcaseData
				FROM	(
							SELECT	PCID,
									WorldId,
									[Level]
							FROM	dbo.[Character]
							WITH	(READUNCOMMITTED)
							WHERE	PCID			= @PCID
							AND		CharacterState	IN (2, 3, 4, 5)
						)	[Character]
						INNER LOOP JOIN
						(
							SELECT	PCID,
									ShowcaseData
							FROM	dbo.CharacterData
							WITH	(READUNCOMMITTED, FORCESEEK)
						)	CharacterData
						ON	CharacterData.PCID	= [Character].PCID;
			END
			ELSE	BEGIN
				SELECT	[Character].PCID,
						[Character].WorldId,
						[Character].[Level],
						CharacterData.ShowcaseData
				FROM	(
							SELECT	PCID,
									WorldId,
									[Level]
							FROM	dbo.[Character]
							WITH	(READUNCOMMITTED, INDEX(IX_Character_CharacterName_CharacterState))
							WHERE	CharacterName	= @CharacterName
							AND		CharacterState	IN (2, 3, 4, 5)
						)	[Character]
						INNER LOOP JOIN
						(
							SELECT	PCID,
									ShowcaseData
							FROM	dbo.CharacterData
							WITH	(READUNCOMMITTED, FORCESEEK)
						)	CharacterData
						ON	CharacterData.PCID	= [Character].PCID;
			END
		END
		
		RETURN	@ERR_SUCCESS;
	END TRY
	BEGIN CATCH
		IF	(XACT_STATE() != 0 AND @INIT_TRANCOUNT = 0)	BEGIN
			ROLLBACK;
			EXEC dbo.usp_LogError;
		END
		
		DECLARE	@ERR_NUMBER		INT				= ERROR_NUMBER(),
				@ERR_SEVERITY	INT				= ERROR_SEVERITY(),
				@ERR_STATE		INT				= ERROR_STATE(),
				@ERR_PROCEDURE	NVARCHAR(126)	= ERROR_PROCEDURE(),
				@ERR_MESSAGE	NVARCHAR(2048)	= ERROR_MESSAGE(),
				@ERR_CODE		INT				= @ERR_FAILURE;
		
		IF	(@ERR_NUMBER >= 50000)	BEGIN
			IF	(@ERR_PROCEDURE = OBJECT_NAME(@@PROCID))
				SET	@ERR_CODE = @ERR_STATE;
		END
		
		IF	(@@NESTLEVEL = 1)
			RAISERROR(N'[%s], %s', @ERR_SEVERITY, @ERR_CODE, @ERR_PROCEDURE, @ERR_MESSAGE);
		ELSE
			RAISERROR(@ERR_MESSAGE, @ERR_SEVERITY, @ERR_CODE);
		
		RETURN	@ERR_CODE;
	END CATCH
END


