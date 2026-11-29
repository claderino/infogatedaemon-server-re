-- Source: BlGame01_RE.dbo.usp_RetrieveCharacterGuildInfoList (OBJECT_DEFINITION, read-only export)
-- ===========================================================
-- Title		:	usp_RetrieveCharacterGuildInfoList
-- Author		:	AIA¢¿ë / Chang-yong Lee (sibukano@ncsoft.com)
-- Create date	:	2014-07-07
-- Description	:	
-- ===========================================================
CREATE PROCEDURE dbo.usp_RetrieveCharacterGuildInfoList
(
	@PCID1		BIGINT,
	@PCID2		BIGINT	= NULL,
	@PCID3		BIGINT	= NULL,
	@PCID4		BIGINT	= NULL,
	@PCID5		BIGINT	= NULL,
	@PCID6		BIGINT	= NULL,
	@PCID7		BIGINT	= NULL,
	@PCID8		BIGINT	= NULL,
	@PCID9		BIGINT	= NULL,
	@PCID10		BIGINT	= NULL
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
		IF	(	(COALESCE(	@PCID1, @PCID2, @PCID3, @PCID4, @PCID5, @PCID6, @PCID7, @PCID8, @PCID9, @PCID10	)	IS NULL)
				OR	(@PCID1		IS NOT NULL AND @PCID1	<= 0)
				OR	(@PCID2		IS NOT NULL AND @PCID2	<= 0)
				OR	(@PCID3		IS NOT NULL AND @PCID3	<= 0)
				OR	(@PCID4		IS NOT NULL AND @PCID4	<= 0)
				OR	(@PCID5		IS NOT NULL AND @PCID5	<= 0)
				OR	(@PCID6		IS NOT NULL AND @PCID6	<= 0)
				OR	(@PCID7		IS NOT NULL AND @PCID7	<= 0)
				OR	(@PCID8		IS NOT NULL AND @PCID8	<= 0)
				OR	(@PCID9		IS NOT NULL AND @PCID9	<= 0)
				OR	(@PCID10	IS NOT NULL AND @PCID10	<= 0)	)
			RAISERROR(N'invalid parameter', 16, @ERR_FAILURE);
		
		BEGIN
			SELECT	Parameter.PCID,
					Guild.GuildID,
					Guild.GuildName,
					GuildUniform.UniformParam1,
					GuildUniform.UniformParam2,
					GuildUniform.UniformParam3,
					GuildUniform.UniformParam4,
					GuildUniform.UniformParam5,
					GuildUniform.UniformParam6,
					GuildUniform.UniformParam7,
					GuildUniform.UniformParam8,
					GuildUniform.UniformParam9,
					GuildUniform.UniformParam10,
					GuildUniform.UniformParam11,
					GuildUniform.UniformParam12,
					GuildUniform.UniformParam13,
					GuildUniform.UniformParam14,
					GuildUniform.UniformParam15,
					GuildUniform.UniformParam16,
					GuildUniform.UniformParam17,
					GuildUniform.UniformParam18,
					GuildUniform.UniformParam19,
					GuildUniform.UniformParam20,
					GuildUniform.UniformParam21,
					GuildUniform.UniformParam22,
					GuildUniform.UniformParam23,
					GuildUniform.UniformParam24,
					GuildUniform.UniformParam25,
					GuildUniform.UniformParam26,
					GuildUniform.UniformParam27,
					GuildUniform.UniformParam28
			FROM	(
						SELECT	PCID
						FROM	(
									VALUES
									(@PCID1), (@PCID2), (@PCID3), (@PCID4), (@PCID5),
									(@PCID6), (@PCID7), (@PCID8), (@PCID9), (@PCID10)
								)	Parameter	(PCID)
						WHERE	PCID IS NOT NULL
					)	Parameter
					LEFT OUTER LOOP JOIN dbo.GuildMember	WITH (READUNCOMMITTED, FORCESEEK)	ON	GuildMember.PCID = Parameter.PCID
					LEFT OUTER LOOP JOIN dbo.Guild			WITH (READUNCOMMITTED, FORCESEEK)	ON	Guild.GuildID = GuildMember.GuildID
					LEFT OUTER LOOP JOIN dbo.GuildUniform	WITH (READUNCOMMITTED, FORCESEEK)	ON	GuildUniform.UniformID = Guild.UniformID;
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


